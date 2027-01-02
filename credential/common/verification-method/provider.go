package verificationmethod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/safehttp"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// ErrDIDNotFound is returned by a ResolverProvider when the DID does not
// exist or has been deactivated. RequireDocumentOf and the selectors return it
// for the document of a deactivated DID, but SelectVMForPurpose with a kid does
// not check that. Callers can distinguish this from a
// transport failure using errors.Is.
var ErrDIDNotFound = errors.New("verificationmethod: DID not found or deactivated")

// ErrMethodNotFound is returned when the DID document does not list the key
// asked for, to sign or to verify: the key named is not in it or not under the
// verification relationship used (assertionMethod for a credential,
// authentication for a presentation), or a signing call or a JwtProof2020 proof
// names no key and the relationship lists none. It is also returned when the
// verificationMethod of a proof is not a DID URL or has no fragment, before the
// DID is resolved; a JwtProof2020 proof names its signer in its JWT, so its
// verificationMethod is not read that way. And it is returned when the id of the
// listed method has no fragment, on a token only when it is the document's id, when
// the method has another controller than its document (RequireController), and when a
// JOSE or COSE token needs a JsonWebKey and the method is of another type
// (ResolveJOSESigningVM). A
// listed key that may not be used is another error, as ErrKeyRevoked. Use errors.Is to test.
var ErrMethodNotFound = errors.New("verificationmethod: no such verification method")

// ErrDIDNotSupported is returned by a ResolverProvider when the DID resolver
// refuses the DID or its method: HTTP 400 or 501, or an error of a type DID
// Resolution §9.1 gives one of those statuses (INVALID_DID, INVALID_DID_URL,
// INVALID_OPTIONS, METHOD_NOT_SUPPORTED, FEATURE_NOT_SUPPORTED).
var ErrDIDNotSupported = errors.New("verificationmethod: the DID resolver does not resolve this DID")

// ErrInvalidDocument is returned by a ResolverProvider when the response was
// received but its body is not a DID document this SDK reads: JSON
// didresolver.ReadResolution refuses, or a document didresolver.CheckDocument
// refuses (CID 1.0 §2.2, §2.3; a method with no material is not refused), or one
// that does not decode as a DIDDocument. RequireDocumentOf returns it too, for
// no document, for the document of another DID and for a deactivated that is not
// a boolean; the selectors that refuse a deactivated DID return it for the last
// of these. Callers can distinguish this from a transport failure.
var ErrInvalidDocument = errors.New("verificationmethod: invalid DID document")

// ErrKeyRevoked is returned when a verification method is revoked: on signing,
// when the key to sign with was revoked at any time or carries a hard reason
// (with no key pinned: the only key, or the latest listed key when no listed
// key may sign; see SelectDefaultSigningVM); on picking a key to sign with
// by the same rule, when no listed key may sign (SelectLatestActiveVMForPurpose,
// SelectLatestActiveVMForKey, and SelectVMForPurpose with no kid, so there it
// can name a key a verifier would still accept); on verifying, when the key
// was revoked at or before the time of verifying and the verifier did not accept
// it with WithAcceptKey or WithAcceptRevokedKeys (the time a proof states
// it was signed is not read).
// Use errors.Is to test.
var ErrKeyRevoked = errors.New("verificationmethod: key revoked")

// ResolverProvider resolves a DID Document by DID.
//
// The identifier may be any absolute URL, of any scheme and host, and the sender of
// a token chooses it: it is the issuer, the holder, or the kid up to its "#", read
// before any signature is checked. An issuer or holder is not even checked to be a
// URL. So an implementation that fetches what it is asked for must filter it first,
// by scheme and host ("file:", "http://127.0.0.1/"), and return an error for an
// identifier it does not serve.
//
// Implementations should only concern themselves with fetching/parsing a DID
// document. Higher-level operations (VM selection, key extraction, purpose
// checks) are provided as helper functions in this package.
//
// ctx is required so callers can propagate cancellation and deadlines to
// the underlying I/O (HTTP, gRPC, etc.). Implementations that do no I/O
// (e.g. an in-memory test resolver) may ignore it.
//
// An implementation reports a deactivated DID with an error that wraps
// ErrDIDNotFound, as HTTPResolver does, or with the document and deactivated
// true in its DIDDocumentMetadata, which RequireDocumentOf refuses the same way.
// One that does neither has the DID treated as active.
// A document it returned is not changed afterwards: Verify can hold two at once.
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
	// err is a nil option NewHTTPResolver was given; ResolveDocument returns it.
	err error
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

// NewHTTPResolver creates an HTTP-backed ResolverProvider. A nil option makes
// every ResolveDocument fail with jose.ErrInvalidArgument.
func NewHTTPResolver(baseURL string, opts ...Option) *HTTPResolver {
	r := &HTTPResolver{
		baseURL: baseURL,
		client:  defaultHTTPClient,
	}
	if r.err = optrules.RefuseNil(opts); r.err != nil {
		return r
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// ResolveDocument fetches and parses the DID Document for the given DID.
// Status 404 or 410, a deactivated DID and NOT_FOUND are ErrDIDNotFound; 400,
// 501 and the error types DID Resolution v1.0 (CRD 28 November 2026) §9.1
// gives them are ErrDIDNotSupported. A body didresolver.ReadResolution or
// didresolver.CheckDocument refuses, or one that does not decode as a
// DIDDocument, is ErrInvalidDocument. A method embedded in a relationship is
// read as written for it (DIDDocument.MethodFor). An empty base URL is
// jose.ErrInvalidArgument. An empty did, a failed request, any other status or
// error type, and a body over 1 MiB are other errors.
func (r *HTTPResolver) ResolveDocument(ctx context.Context, did string) (*DIDDocument, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: the DID resolver is nil", jose.ErrInvalidArgument)
	}
	if r.err != nil {
		return nil, fmt.Errorf("DID resolver: %w", r.err)
	}
	if did == "" {
		return nil, fmt.Errorf("did is empty")
	}
	if r.baseURL == "" {
		return nil, fmt.Errorf("%w: the DID resolver base URL is empty, so no DID can be read: set it, or pass a resolver", jose.ErrInvalidArgument)
	}

	apiURL := r.baseURL + "/" + url.PathEscape(did)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build HTTP request: %w", errtext.WithoutURL(err))
	}
	deadline := safehttp.Deadline(r.client)
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to make HTTP request to DID resolver: %w", errtext.WithoutURL(err))
	}
	defer resp.Body.Close()

	if err := answerError(didresolver.StatusAnswer(resp.StatusCode), http.StatusText(resp.StatusCode)); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DID resolver API returned non-200 status: %s", errtext.Line(resp.Status))
	}

	// The document comes from outside: read at most maxDocumentBytes, as
	// digitalcredential's didresolver does.
	body, err := safehttp.ReadBody(ctx, deadline, resp.Body, maxDocumentBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body from DID resolver: %w", errtext.WithoutURL(err))
	}
	if len(body) > maxDocumentBytes {
		// A failed retrieval, as for didresolver's ErrBodyTooLarge: the
		// resolver said nothing about the DID.
		return nil, fmt.Errorf("DID resolver response is over %d bytes", maxDocumentBytes)
	}
	return decodeResolution(body, did)
}

// maxDocumentBytes bounds a DID resolver response.
const maxDocumentBytes = 1 << 20

// decodeResolution reads body by the functions digitalcredential's
// didresolver reads a resolver's answer with, so one body means one thing
// on the VC path and the DC path:
//   - didresolver.ReadResolution reads a DID Resolution Result (DID
//     Resolution §7) or a document alone by the table of §9.1: deactivated
//     (§4.3) and NOT_FOUND are ErrDIDNotFound, the error types of 400 and 501
//     ErrDIDNotSupported, any other a failed retrieval, and a body it refuses
//     (invalid UTF-8, a name given twice, more than one value, a metadata or
//     didDocument that is not an object, a deactivated that is not a boolean)
//     ErrInvalidDocument. didDocumentMetadata is read at the top level and
//     inside a result's didDocument, and an error of the result answers before
//     a fault in either;
//   - a document whose id is not did is ErrInvalidDocument;
//   - didresolver.CheckDocument checks the document's structure and each
//     verification method (CID 1.0 §2.2, §2.3, §1.3, §3.3);
//   - a member whose name differs only in case from one DIDDocument,
//     VerificationMethodEntry or JWK reads is dropped, as didresolver, which
//     reads names as written, ignores it (RFC 7517 §4 for a JWK);
//     encoding/json would otherwise read it in place of the member.
//
// RFC 8259 §4 says only that names SHOULD be unique, so refusing a name given
// twice is stricter than it; for a JWK it is one of the two parser behaviours
// RFC 7517 §4 allows. The document is then decoded into DIDDocument. Error
// texts quote nothing of the body.
func decodeResolution(body []byte, did string) (*DIDDocument, error) {
	res, err := didresolver.ReadResolution(body)
	if err != nil {
		return nil, fmt.Errorf("%w: the response: %v", ErrInvalidDocument, err)
	}
	if res.Answer != didresolver.AnswerDocument {
		said := res.ErrorType
		if said == "" {
			switch res.Answer {
			case didresolver.AnswerDeactivated:
				said = "deactivated"
			case didresolver.AnswerNotFound:
				said = "not found"
			default:
				said = "an unknown error"
			}
		}
		if err := answerError(res.Answer, said); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("DID resolver returned %s", said)
	}
	doc := res.Document
	// The document of another DID is not an answer for did, as didresolver
	// refuses it too.
	if id, _ := doc["id"].(string); id != did {
		return nil, fmt.Errorf("%w: the document id is not the DID resolved", ErrInvalidDocument)
	}
	b, err := marshalUnescaped(doc)
	if err != nil {
		return nil, fmt.Errorf("%w: the response does not decode as a DID document", ErrInvalidDocument)
	}
	// DIDDocument.UnmarshalJSON applies didresolver.CheckDocument and drops
	// case-variant member names; its errors name members, not values.
	var out DIDDocument
	if err := json.Unmarshal(b, &out); errors.Is(err, ErrInvalidDocument) {
		return nil, err
	} else if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDocument, err)
	}
	return &out, nil
}

// answerError is the error of an answer of a resolver that says something of
// the DID: not found or deactivated, or refused. Any other answer gives nil.
func answerError(a didresolver.Answer, said string) error {
	switch a {
	case didresolver.AnswerNotFound, didresolver.AnswerDeactivated:
		return fmt.Errorf("%w (%s)", ErrDIDNotFound, said)
	case didresolver.AnswerRefused:
		return fmt.Errorf("%w (%s)", ErrDIDNotSupported, said)
	}
	return nil
}

// The member names encoding/json matches into each type a document is
// decoded into, read from the types so a field added later is covered.
var (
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
		// encoding/json reads the fields of an untagged embedded struct, or
		// pointer to one, as the outer type's. A name it leaves out because
		// two embedded fields give it is still listed: listing a name it does
		// not read only drops a case variant it would ignore anyway.
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if f.Anonymous && name == "" && ft.Kind() == reflect.Struct {
			names = append(names, jsonNames(ft)...)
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

// dropCaseVariants removes from doc, from each of its verification methods
// and from each method's publicKeyJwk the members whose name differs only in
// case from one the decoding type reads.
func dropCaseVariants(doc map[string]any) {
	dropVariants(doc, documentMembers)
	// A method listed in verificationMethod or embedded in a relationship.
	for _, list := range []string{"verificationMethod", "authentication", "assertionMethod"} {
		entries, _ := doc[list].([]any)
		for _, e := range entries {
			vm, ok := e.(map[string]any)
			if !ok {
				continue // a reference
			}
			dropVariants(vm, methodMembers)
			if jwk, ok := vm["publicKeyJwk"].(map[string]any); ok {
				dropVariants(jwk, typedMembers)
			}
		}
	}
}

func dropVariants(obj map[string]any, names []string) {
	for name := range obj {
		if slices.Contains(names, name) {
			continue
		}
		for _, want := range names {
			if strings.EqualFold(name, want) {
				delete(obj, name)
				break
			}
		}
	}
}
