// The HTTP(S) binding of DID Resolution §9.1: a DIDResolver over the
// endpoint of a DID resolver service.

package didcore

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/didcore/safehttp"
	"github.com/pilacorp/go-credential-sdk/didcore/uri"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// httpMediaTypes is sent as Accept and judges the response. application/did-resolution
// comes first, the form §9.1 asks for to get the metadata; the rest are the
// JSON forms of a document alone (§9.2.2, DID Core 1.0 §6), since a resolver
// may answer with one.
var httpMediaTypes = []string{
	"application/did-resolution",
	"application/did",
	"application/did+json",
	"application/did+ld+json",
	"application/ld+json",
	"application/json",
}

// httpLimits bounds a request; §9.1 sets none, so every value is SDK policy.
// safehttp.SameOrigin keeps redirects on the origin of the configured
// endpoint, which is the party the operator chose to trust.
var httpLimits = safehttp.Limits{
	Timeout:      5 * time.Second,
	MaxRedirects: 3,
	MaxBytes:     1 << 20,
	Follow:       safehttp.SameOrigin,
}

// ResolutionError is the answer of a resolver that received a response for a
// DID but hands over no document: Answer is what the response says (Refused,
// NotFound or Deactivated) and Said names what the resolver sent, for the
// text. A caller maps it to the sentinels of its own contract, as
// digitalcredential/issuerkey/didresolver does with AnswerError.
type ResolutionError struct {
	Answer Answer
	Said   string
}

func (e *ResolutionError) Error() string {
	return "didresolver: resolver returned " + e.Said
}

// HTTPResolver is the DID resolver of the HTTP(S) endpoint of DID Resolution
// §9.1. It is safe for concurrent use.
type HTTPResolver struct {
	endpoint string // without a final "/"
	client   *http.Client
}

// NewHTTPResolver returns a resolver for the DID resolver endpoint of DID
// Resolution §9.1, such as https://resolver.example/1.0/identifiers: the DID
// is appended to it. The endpoint must be https with a host, and no userinfo,
// query or fragment, else the error is jose.ErrInvalidArgument. client nil
// uses a client that refuses addresses that are not globally reachable, so a
// resolver inside the deployment's own network needs a client of the
// deployment.
func NewHTTPResolver(endpoint string, client *http.Client) (*HTTPResolver, error) {
	u, err := url.Parse(endpoint)
	if err != nil || !uri.Valid(endpoint) || !safehttp.HTTPSURL(u) || strings.ContainsAny(endpoint, "?#") {
		// DID Resolution §9.1: every HTTPS binding MUST use TLS.
		return nil, fmt.Errorf("%w: didresolver: Config.URL must be https, without userinfo, query or fragment", jose.ErrInvalidArgument)
	}
	if client == nil {
		client = safehttp.NewClient()
	}
	return &HTTPResolver{endpoint: strings.TrimRight(endpoint, "/"), client: client}, nil
}

// Resolve requests did from the endpoint and reads the status by the table of
// §9.1. PathEscape keeps ":" and turns "%" into "%25", so the resolver decodes
// back the exact DID, percent-encoding included.
func (h *HTTPResolver) Resolve(ctx context.Context, did string) ([]byte, error) {
	body, _, err := safehttp.Get(ctx, h.client, h.endpoint+"/"+url.PathEscape(did), httpMediaTypes, httpLimits)
	if err == nil {
		return body, nil
	}
	var status *safehttp.StatusError
	if errors.As(err, &status) {
		if a := StatusAnswer(status.Code); a != AnswerDocument && a != AnswerNone {
			return nil, &ResolutionError{Answer: a, Said: fmt.Sprintf("status %d", status.Code)}
		}
	}
	return nil, fmt.Errorf("didresolver: resolver request failed: %w", err)
}
