package verificationmethod

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/safehttp"
	"github.com/pilacorp/go-credential-sdk/didcore"
	"github.com/pilacorp/go-credential-sdk/jose"
)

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
// gives them are ErrDIDNotSupported. A body didcore.ReadResolution or
// didcore.CheckDocument refuses, or one that does not decode as a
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

	if err := answerError(didcore.StatusAnswer(resp.StatusCode), http.StatusText(resp.StatusCode)); err != nil {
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
//   - didcore.ReadResolution reads a DID Resolution Result (DID
//     Resolution §7) or a document alone by the table of §9.1: deactivated
//     (§4.3) and NOT_FOUND are ErrDIDNotFound, the error types of 400 and 501
//     ErrDIDNotSupported, any other a failed retrieval, and a body it refuses
//     (invalid UTF-8, a name given twice, more than one value, a metadata or
//     didDocument that is not an object, a deactivated that is not a boolean)
//     ErrInvalidDocument. didDocumentMetadata is read at the top level and
//     inside a result's didDocument, and an error of the result answers before
//     a fault in either;
//   - a document whose id is not did is ErrInvalidDocument;
//   - didcore.CheckDocument checks the document's structure and each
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
	res, err := didcore.ReadResolution(body)
	if err != nil {
		return nil, fmt.Errorf("%w: the response: %v", ErrInvalidDocument, err)
	}
	if res.Answer != didcore.AnswerDocument {
		said := res.ErrorType
		if said == "" {
			switch res.Answer {
			case didcore.AnswerDeactivated:
				said = "deactivated"
			case didcore.AnswerNotFound:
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
	b, err := didcore.MarshalUnescaped(doc)
	if err != nil {
		return nil, fmt.Errorf("%w: the response does not decode as a DID document", ErrInvalidDocument)
	}
	// DIDDocument.UnmarshalJSON applies didcore.CheckDocument and drops
	// case-variant member names; its errors name members, not values.
	var out DIDDocument
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidDocument, err)
	}
	return &out, nil
}

// answerError is the error of an answer of a resolver that says something of
// the DID: not found or deactivated, or refused. Any other answer gives nil.
func answerError(a didcore.Answer, said string) error {
	switch a {
	case didcore.AnswerNotFound, didcore.AnswerDeactivated:
		return fmt.Errorf("%w (%s)", ErrDIDNotFound, said)
	case didcore.AnswerRefused:
		return fmt.Errorf("%w (%s)", ErrDIDNotSupported, said)
	}
	return nil
}
