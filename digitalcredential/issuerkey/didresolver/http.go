// The causes of a failed HTTP request of a Resolver made with Config.URL. The
// HTTP(S) binding of DID Resolution §9.1 lives in didcore (NewHTTPResolver);
// these names and the errors are that package's.
package didresolver

import "github.com/pilacorp/go-credential-sdk/didcore/safehttp"

var (
	// ErrRedirectNotAllowed: a redirect leaves the origin of Config.URL.
	ErrRedirectNotAllowed = safehttp.ErrNotFollowed
	// ErrRedirectTargetNotAllowed: a redirect to a URL that is not https with
	// a host and no userinfo.
	ErrRedirectTargetNotAllowed = safehttp.ErrRedirectTargetNotAllowed
	// ErrTooManyRedirects: a request met more than 3 redirects.
	ErrTooManyRedirects = safehttp.ErrTooManyRedirects
	// ErrContentTypeNotAccepted: the response is not one of the JSON forms of
	// a resolution result or a DID document.
	ErrContentTypeNotAccepted = safehttp.ErrContentTypeNotAccepted
	// ErrBodyTooLarge: the body of the response is over 1 MiB.
	ErrBodyTooLarge = safehttp.ErrBodyTooLarge
	// ErrAddressBlocked: the default client refused an address that is not
	// globally reachable; a resolver on such an address needs
	// Config.HTTPClient.
	ErrAddressBlocked = safehttp.ErrBlockedAddress
)

// StatusError: the DID resolver answered with a status §9.1 gives no definite
// meaning here, held in Code. It is the same type as issuermeta.StatusError.
type StatusError = safehttp.StatusError
