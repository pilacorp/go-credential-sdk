package verificationmethod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/jose"
)

// ErrDIDNotFound is returned by a ResolverProvider when the DID does not
// exist or has been deactivated. Callers can distinguish this from a
// transport failure using errors.Is.
var ErrDIDNotFound = errors.New("verificationmethod: DID not found or deactivated")

// ErrDIDNotSupported is returned by a ResolverProvider when the DID resolver
// refuses the DID or its method: HTTP 400 or 501, or an error of a type DID
// Resolution §9.1 gives one of those statuses (INVALID_DID, INVALID_DID_URL,
// INVALID_OPTIONS, METHOD_NOT_SUPPORTED, FEATURE_NOT_SUPPORTED).
var ErrDIDNotSupported = errors.New("verificationmethod: the DID resolver does not resolve this DID")

// ErrInvalidDocument is returned by a ResolverProvider when the response was
// received but its body cannot be read as a DID document: JSON the reader
// refuses, a verification method without id, type or controller as a string
// or with a member it reads given as null, or a body that does not decode as
// a DIDDocument. Callers can distinguish this from a transport failure.
var ErrInvalidDocument = errors.New("verificationmethod: invalid DID document")

// ResolverProvider resolves a DID Document by DID.
//
// Implementations should only concern themselves with fetching/parsing a DID
// document. Higher-level operations (VM selection, key extraction, purpose
// checks) are provided as helper functions in this package.
//
// ctx is required so callers can propagate cancellation and deadlines to
// the underlying I/O (HTTP, gRPC, etc.). Implementations that do no I/O
// (e.g. an in-memory test resolver) may ignore it.
type ResolverProvider interface {
	ResolveDocument(ctx context.Context, did string) (*DIDDocument, error)
}

// HTTPResolver fetches DID Documents from a Pila-style HTTP DID resolver
// endpoint (`baseURL/<did>` returning JSON). It implements ResolverProvider
// with a single method — all higher-level operations (VM selection, key
// extraction, purpose checks) live as free functions in this package so
// callers that already have a resolved document (e.g. from gRPC) can use
// them without going through HTTP.
type HTTPResolver struct {
	baseURL string
	client  *http.Client
}

var defaultHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
}

// Option configures HTTPResolver construction.
type Option func(*HTTPResolver)

// WithHTTPClient overrides the default HTTP client (10s timeout). Pass nil
// to keep the default.
func WithHTTPClient(client *http.Client) Option {
	return func(r *HTTPResolver) {
		if client == nil {
			return
		}
		r.client = client
	}
}

// NewHTTPResolver creates an HTTP-backed ResolverProvider.
func NewHTTPResolver(baseURL string, opts ...Option) *HTTPResolver {
	r := &HTTPResolver{
		baseURL: baseURL,
		client:  defaultHTTPClient,
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// ResolveDocument fetches and parses the DID Document for the given DID.
// Status 404 or 410, a deactivated DID and NOT_FOUND are ErrDIDNotFound; 400,
// 501 and the error types DID Resolution §9.1 gives them are
// ErrDIDNotSupported; a body it cannot read as a DID document is
// ErrInvalidDocument. An empty did, a failed request, any other status or
// error type, and a body over 1 MiB are other errors.
func (r *HTTPResolver) ResolveDocument(ctx context.Context, did string) (*DIDDocument, error) {
	if did == "" {
		return nil, fmt.Errorf("did is empty")
	}

	apiURL := r.baseURL + "/" + url.PathEscape(did)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build HTTP request: %w", err)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to make HTTP request to DID resolver: %w", err)
	}
	defer resp.Body.Close()

	if err := statusAnswer(resp.StatusCode, http.StatusText(resp.StatusCode)); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DID resolver API returned non-200 status: %s", resp.Status)
	}

	// The document comes from outside: read at most maxDocumentBytes, as
	// digitalcredential's didresolver does.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocumentBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body from DID resolver: %w", err)
	}
	if len(body) > maxDocumentBytes {
		// A failed retrieval, as for didresolver's ErrBodyTooLarge: the
		// resolver said nothing about the DID.
		return nil, fmt.Errorf("DID resolver response is over %d bytes", maxDocumentBytes)
	}
	return decodeResolution(body)
}

// maxDocumentBytes bounds a DID resolver response.
const maxDocumentBytes = 1 << 20

// decodeResolution reads a DID document, or the DID Resolution Result of DID
// Resolution §7 that a §9.1 resolver may send instead, told by its
// didDocument member, as digitalcredential's didresolver reads one:
//   - didDocumentMetadata.deactivated true (§4.4) is ErrDIDNotFound;
//   - a didResolutionMetadata error is read by the §9.1 table: NOT_FOUND is
//     ErrDIDNotFound, the types of 400 and 501 are ErrDIDNotSupported, and any
//     other type is a failed retrieval, not a document;
//   - a body that does not decode, or that readDocumentJSON refuses, is
//     ErrInvalidDocument.
//
// Error texts quote nothing of the body.
func decodeResolution(body []byte) (*DIDDocument, error) {
	if err := readDocumentJSON(body); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidDocument, err)
	}
	var result resolutionResult
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("%w: the response is not a JSON object", ErrInvalidDocument)
	}
	if result.DIDDocumentMetadata["deactivated"] == true {
		return nil, fmt.Errorf("%w: the DID is deactivated", ErrDIDNotFound)
	}
	if e, ok := result.DIDResolutionMetadata["error"]; ok && e != nil {
		return nil, resolutionError(e)
	}
	if len(result.DIDDocument) > 0 {
		body = result.DIDDocument
	}
	var doc DIDDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("%w: the response does not decode as a DID document", ErrInvalidDocument)
	}
	return &doc, nil
}

// resolutionResult is what decodeResolution reads of a DID Resolution
// Result (DID Resolution §7).
type resolutionResult struct {
	DIDDocument           json.RawMessage        `json:"didDocument"`
	DIDDocumentMetadata   map[string]interface{} `json:"didDocumentMetadata"`
	DIDResolutionMetadata map[string]interface{} `json:"didResolutionMetadata"`
}

// The member names encoding/json matches into each type that decodes a
// resolution, read from the types so a field added later is covered:
// readDocumentJSON holds them to their exact spelling.
var (
	resultMembers   = jsonNames(reflect.TypeOf(resolutionResult{}))
	documentMembers = jsonNames(reflect.TypeOf(DIDDocument{}))
	methodMembers   = jsonNames(reflect.TypeOf(VerificationMethodEntry{}))
)

// jsonNames returns the member names encoding/json decodes into the exported
// fields of struct type t, the fields of an untagged embedded struct
// included, as encoding/json promotes them.
func jsonNames(t reflect.Type) []string {
	var names []string
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" && f.Type.Kind() == reflect.Struct {
			names = append(names, jsonNames(f.Type)...)
			continue
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		names = append(names, name)
	}
	return names
}

// readDocumentJSON refuses what encoding/json would read otherwise than
// digitalcredential's didresolver, which reads the same response, so one
// document gives both readers the same keys:
//   - JSON that jose.DecodeJSONObject refuses: invalid UTF-8 (RFC 8259 §8.1),
//     a name given twice in one object, or more than one value;
//   - a member whose name differs only in case from one the decoding types
//     read, since encoding/json matches names regardless of case;
//   - a verification method without id, type or controller as a string, or
//     with a member this SDK reads given as null (CID 1.0 §2.2), as
//     didresolver refuses a document that does not conform (CID 1.0 §1.3,
//     §3.3); a member it does not read is not checked;
//   - a DID Resolution Result whose didDocument is not an object, null
//     included, unless it says the DID is deactivated or has an error.
//
// RFC 8259 §4 says only that names SHOULD be unique, so refusing a name
// given twice is stricter than it; for a JWK it is one of the two parser
// behaviours RFC 7517 §4 allows. It is refused because the two readers would
// otherwise keep different values.
// The texts name only this package's own member names.
func readDocumentJSON(body []byte) error {
	top, err := jose.DecodeJSONObject(body)
	if err != nil {
		return errors.New("the response is not a single JSON object in valid UTF-8 with unique member names")
	}
	// The result members are read at the top of both forms, as didresolver
	// reads them; a deactivated DID or a resolution error needs no document.
	if err := exactNames(top, resultMembers); err != nil {
		return err
	}
	if meta, _ := top["didDocumentMetadata"].(map[string]any); meta["deactivated"] == true {
		return nil
	}
	if meta, _ := top["didResolutionMetadata"].(map[string]any); meta["error"] != nil {
		return nil
	}
	doc := top
	if v, ok := top["didDocument"]; ok {
		if doc, _ = v.(map[string]any); doc == nil {
			return errors.New("the DID Resolution Result has no DID document")
		}
	}
	if err := exactNames(doc, documentMembers); err != nil {
		return err
	}
	methods, _ := doc["verificationMethod"].([]any)
	for _, e := range methods {
		vm, _ := e.(map[string]any)
		if vm == nil {
			continue // the typed decode refuses it
		}
		if err := conformingMethod(vm); err != nil {
			return err
		}
	}
	return nil
}

// conformingMethod holds one verification method to CID 1.0 §2.2 where the
// typed decode would not: id, type and controller present as strings, no
// member this SDK reads given as null, and the JWK's typed members spelled
// exactly and not null.
func conformingMethod(vm map[string]any) error {
	if err := exactNames(vm, methodMembers); err != nil {
		return err
	}
	for _, name := range []string{"id", "type", "controller"} {
		if _, ok := vm[name].(string); !ok {
			return fmt.Errorf("a verification method has no %s string (CID 1.0 §2.2)", name)
		}
	}
	for _, name := range methodMembers {
		if v, present := vm[name]; present && v == nil {
			return fmt.Errorf("a verification method gives %s as null (CID 1.0 §2.2)", name)
		}
	}
	if jwk, ok := vm["publicKeyJwk"].(map[string]any); ok {
		if err := exactNames(jwk, typedMembers); err != nil {
			return err
		}
		for _, name := range typedMembers {
			if v, present := jwk[name]; present && v == nil {
				return fmt.Errorf("a publicKeyJwk gives %s as null (RFC 7517 §4)", name)
			}
		}
	}
	return nil
}

// exactNames refuses a member of obj whose name equals one of names in
// another case.
func exactNames(obj map[string]any, names []string) error {
	for name := range obj {
		if slices.Contains(names, name) {
			continue
		}
		for _, want := range names {
			if strings.EqualFold(name, want) {
				return fmt.Errorf("a member name differs only in case from %s", want)
			}
		}
	}
	return nil
}

// statusOf is the table of DID Resolution §9.1: the HTTP status of each error
// type of §8. digitalcredential's didresolver reads results by the same table,
// so a resolver's answer means the same on both paths.
var statusOf = map[string]int{
	"INVALID_DID":                  http.StatusBadRequest,
	"INVALID_DID_URL":              http.StatusBadRequest,
	"INVALID_OPTIONS":              http.StatusBadRequest,
	"NOT_FOUND":                    http.StatusNotFound,
	"REPRESENTATION_NOT_SUPPORTED": http.StatusNotAcceptable,
	"INVALID_DID_DOCUMENT":         http.StatusInternalServerError,
	"METHOD_NOT_SUPPORTED":         http.StatusNotImplemented,
	"FEATURE_NOT_SUPPORTED":        http.StatusNotImplemented,
	"INTERNAL_ERROR":               http.StatusInternalServerError,
}

// statusAnswer is what a §9.1 status says: 400 and 501 refuse the DID, 404 and
// 410 say it does not exist or is deactivated. Any other status is no answer
// and gives nil.
func statusAnswer(status int, said string) error {
	switch status {
	case http.StatusBadRequest, http.StatusNotImplemented:
		return fmt.Errorf("%w (%s)", ErrDIDNotSupported, said)
	case http.StatusNotFound, http.StatusGone:
		return fmt.Errorf("%w (%s)", ErrDIDNotFound, said)
	}
	return nil
}

// resolutionError is the error of a result whose didResolutionMetadata holds
// error: an object whose type is a §8 URL. A type outside that namespace, or
// an error in another form, is an unknown error. The text names a §8 type or
// none, never text of the resolver.
func resolutionError(e interface{}) error {
	obj, _ := e.(map[string]interface{})
	typ, _ := obj["type"].(string)
	name, inNamespace := strings.CutPrefix(typ, "https://www.w3.org/ns/did#")
	status, known := statusOf[name]
	if !inNamespace || !known {
		return errors.New("DID resolver returned an unknown error")
	}
	if err := statusAnswer(status, name); err != nil {
		return err
	}
	return fmt.Errorf("DID resolver returned %s", name)
}
