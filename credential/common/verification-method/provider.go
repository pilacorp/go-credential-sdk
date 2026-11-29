package verificationmethod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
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

// ErrInvalidDocument is returned by a ResolverProvider when the HTTP
// response was received but the body could not be decoded as a valid DID
// document. Callers can distinguish this from a transport failure.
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
// Returns an error when did is empty, the HTTP call fails, the response
// status is non-2xx, or the body fails to decode as a DID Document.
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
//   - a body that does not decode is ErrInvalidDocument.
//
// Error texts quote nothing of the body.
func decodeResolution(body []byte) (*DIDDocument, error) {
	var result struct {
		DIDDocument           json.RawMessage        `json:"didDocument"`
		DIDDocumentMetadata   map[string]interface{} `json:"didDocumentMetadata"`
		DIDResolutionMetadata map[string]interface{} `json:"didResolutionMetadata"`
	}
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
