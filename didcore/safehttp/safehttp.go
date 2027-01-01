// Package safehttp fetches documents whose URL comes from untrusted input.
//
// draft-ietf-oauth-sd-jwt-vc-19 §3 and §7.1: an https URL with a host and no
// userinfo on every hop (RFC 9110 §4.2.2, §4.2.4), a bounded number of
// redirects, time and size bounds, a 2xx status (RFC 9110 §15.3) of the
// expected media type, and no connection to an address that is not globally
// reachable. draft-ietf-oauth-status-list-21 §8.2: a 2xx status and the
// registered media type; §11.4 (redirect loops): bounded by the redirect
// limit. Applying the sd-jwt-vc-19 rules to a status list uri is this
// package's policy: status-list-21 §6.2 leaves further restrictions on that
// uri to the Relying Party, so a caller may allow http (Limits.AllowHTTP).
//
// The address check sits in the dialer of NewClient, so it sees the address
// actually connected to, after DNS resolution and on every redirect. It cannot
// know hosts reachable only inside the caller's own network (§7.1); those are
// left to the deployment's egress policy.
package safehttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
)

// ErrBlockedAddress: the dialer of NewClient refused an address Blocked
// reports. It stays visible to errors.Is through the error Get returns.
var ErrBlockedAddress = errors.New("safehttp: blocked address")

// Limits bound one call of Get. The timeout and the byte cap guard different
// things: a body under the cap can still stall forever, and a fast server can
// still send too much.
type Limits struct {
	Timeout      time.Duration // whole fetch: connecting, redirects, headers and body; must be > 0
	MaxRedirects int           // redirects followed; 0 or less follows none
	MaxBytes     int64         // largest body accepted; 0 < MaxBytes < math.MaxInt64
	// AllowHTTP lets the URL and every redirect target be http as well as
	// https, for a caller whose standard leaves the scheme to it; the host
	// and userinfo rules of HTTPSURL still hold.
	AllowHTTP bool
	// Follow, when set, refuses a redirect it reports false for, given the
	// URL Get was given and the URL the redirect would request; the refusal
	// matches ErrNotFollowed. It judges every hop against that first URL,
	// after the scheme and host check and before the redirect count.
	Follow func(start, target *url.URL) bool
	// AnyContentType keeps sending the media types in Accept but does not
	// judge the Content-Type of the response, for a caller whose standard
	// puts that MUST on the server and checks the type in the content.
	AnyContentType bool
}

// maxHeaderBytes caps response headers, which would otherwise default to
// 10 MB, far above any body cap.
const maxHeaderBytes = 64 << 10

// NewClient returns the client to pass to Get. Its dialer refuses every
// address Blocked reports, and it never uses a proxy from the environment,
// since a proxy would connect on its behalf and hide the real address. Create
// it once and reuse it: it keeps idle connections.
func NewClient() *http.Client {
	// net/http keeps dialing after the request is canceled, to reuse the
	// connection, so Limits.Timeout does not end a stalled connect or TLS
	// handshake; these bounds do. Every caller's fetch ends within 5 seconds,
	// so a dial or handshake past that serves only a fetch that has failed,
	// and holds a socket to a host the token may have chosen.
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: control}
	return &http.Client{Transport: &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		TLSHandshakeTimeout:    5 * time.Second,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           100,
		IdleConnTimeout:        90 * time.Second,
		MaxResponseHeaderBytes: maxHeaderBytes,
	}}
}

func control(_, address string, _ syscall.RawConn) error {
	// An address that is not ip:port is refused too: the dialer passes an
	// empty host unresolved (":443"), and dialing it reaches the local host.
	ap, err := netip.ParseAddrPort(address)
	if err != nil || Blocked(ap.Addr()) {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, address)
	}
	return nil
}

// HTTPSURL reports whether u is an https URL with a host and no userinfo, the
// only URLs Get requests and follows unless Limits.AllowHTTP also lets http
// ones through: draft-ietf-oauth-sd-jwt-vc-19 §3 (HTTPS only), RFC 9110 §4.2.2
// (an https URI with an empty host is invalid; dialing ":443" reaches the local
// host) and §4.2.4 (a recipient SHOULD treat userinfo as an error, since it can
// obscure the authority; this package always does). A nil u is false.
func HTTPSURL(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

// Allows reports whether Get may request u: HTTPSURL, or with AllowHTTP the
// same rules for an http URL.
func (l Limits) Allows(u *url.URL) bool {
	if l.AllowHTTP && u != nil && u.Scheme == "http" {
		return u.Hostname() != "" && u.User == nil
	}
	return HTTPSURL(u)
}

// StatusError is a final response whose status is not 2xx. Its own type lets
// a caller tell a missing document (404) from a failed retrieval.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("safehttp: status %d", e.Code) }

// Port returns the port of u; when absent, 80 for http and 443 otherwise.
func Port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return "443"
}

// SameOrigin reports whether a and b have one origin (RFC 6454 §4): the same
// scheme, host in any ASCII case, and port, the scheme's default when absent.
// A nil URL shares no origin. It is a safehttp.Limits.Follow for redirects on
// the origin of the requested URL.
func SameOrigin(a, b *url.URL) bool {
	return a != nil && b != nil &&
		strings.EqualFold(a.Scheme, b.Scheme) &&
		asciiLower(a.Hostname()) == asciiLower(b.Hostname()) &&
		Port(a) == Port(b)
}

// asciiLower maps A to Z of s to lower case and leaves every other byte, as
// RFC 6454 §4 lowers a host (i;ascii-casemap).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// checkError is an error of a check of Get: the text it shows and the
// sentinel it matches. Its own type lets fetchError show the text of a
// redirect Get's CheckRedirect refuses.
type checkError struct {
	text string
	err  error
}

func (e *checkError) Error() string { return e.text }
func (e *checkError) Unwrap() error { return e.err }

// The sentinels of Get's own checks. An error of one of them matches it with
// errors.Is; its text says what failed.
var (
	// ErrNotFollowed is the redirect Get refuses under Limits.Follow; the
	// caller adds how its own configuration allows it.
	ErrNotFollowed = errors.New("redirect refused")
	// ErrRedirectTargetNotAllowed is a redirect to a URL Get does not
	// request: one that is not https (or http with Limits.AllowHTTP), has
	// no host or has userinfo. It is checked before Limits.Follow.
	ErrRedirectTargetNotAllowed = errors.New("safehttp: redirect target not allowed")
	// ErrTooManyRedirects is a redirect past Limits.MaxRedirects.
	ErrTooManyRedirects = errors.New("safehttp: too many redirects")
	// ErrContentTypeNotAccepted is a final response whose media type is
	// none of those Get was given.
	ErrContentTypeNotAccepted = errors.New("safehttp: content type not accepted")
	// ErrBodyTooLarge is a body over Limits.MaxBytes.
	ErrBodyTooLarge = errors.New("safehttp: body too large")
)

// notFollowed is the refusal of a redirect under Limits.Follow.
var notFollowed = &checkError{text: "redirect refused", err: ErrNotFollowed}

// fetchErr is the error Get returns when net/http fails, requesting or
// reading the body. Its text never holds the request URL or a redirect
// target: net/http puts the request URL with its query, or a Location with
// its userinfo, in the *url.Error and in its cause (RFC 3986 §7.5). Unwrap
// returns that cause as net/http built it.
type fetchErr struct {
	text  string
	cause error
}

func (e *fetchErr) Error() string { return "safehttp: Get: " + e.text }
func (e *fetchErr) Unwrap() error { return e.cause }

// fetchError takes the cause out of the *url.Error and picks the text of the
// first class it matches: a refusal of Get, a context error, a *net.OpError,
// then a fixed text naming what failed for everything else, a caller's
// CheckRedirect or Transport error included, since its text cannot be told
// from net/http's. step names a stage after the request, such as "reading
// body", and goes before the text; it is empty for the request itself.
func fetchError(step string, err error) error {
	cause := err
	var ue *url.Error
	if errors.As(err, &ue) {
		cause = ue.Err
	}
	var refusal *checkError
	var op *net.OpError
	var text string
	switch {
	case errors.As(cause, &refusal):
		text = refusal.text
	case errors.Is(cause, context.Canceled):
		text = context.Canceled.Error()
	case errors.Is(cause, context.DeadlineExceeded):
		text = context.DeadlineExceeded.Error()
	case errors.As(cause, &op):
		// Op, network, ip:port and the cause, such as ErrBlockedAddress or a
		// DNS error naming the host; through a proxy the caller configured,
		// it can be TLS text quoting certificate names the proxy chose. The
		// host can come from untrusted input of any length and script, so the
		// text is cut and quoted.
		text = fmt.Sprintf("%.200q", op.Error())
	default:
		if step == "" {
			return &fetchErr{text: "request failed", cause: cause}
		}
		return &fetchErr{text: step + " failed", cause: cause}
	}
	if step != "" {
		text = step + ": " + text
	}
	return &fetchErr{text: text, cause: cause}
}

// schemes names what Allows accepts, for errors.
func (l Limits) schemes() string {
	if l.AllowHTTP {
		return "http or https"
	}
	return "https"
}

// Get fetches rawURL and returns the body and the response header. rawURL and
// every redirect target must pass HTTPSURL (with l.AllowHTTP, or be an http
// URL with a host and no userinfo), and at most l.MaxRedirects
// redirects are followed, all checked before the next request is sent; with
// l.Follow a redirect target must also be one it reports true for. The
// whole fetch ends within l.Timeout, or the Timeout of c when that is shorter;
// a body that ends after it is an error too, since it may have been cut off.
// The status must be 2xx, and the media
// type of Content-Type must be one of mediaTypes (ASCII case ignored,
// parameters allowed); the list, joined by ", ", is also sent as Accept (RFC
// 9110 §12.5.1). An empty list matches no response. A body over l.MaxBytes is
// an error, never truncated. Accept-Encoding is identity, so l.MaxBytes counts
// the bytes the server sends: with transparent decompression a stream of
// empty deflate blocks adds nothing to the body and only l.Timeout would end
// it. A body sent compressed anyway is returned as is and fails the caller's
// parsing.
//
// The checks above judge the URLs Get sees and the response c returns,
// whatever c. The address check exists only in the transport of NewClient.
// Another client is trusted code: its Transport brings its own dialing, proxy
// and TLS rules and can send a request elsewhere, and l.Timeout bounds it only
// if it honours the request context. Its CheckRedirect runs before these
// checks, so a URL it rewrites is checked too.
//
// A final status that is not 2xx is a *StatusError. A refused redirect
// matches ErrRedirectTargetNotAllowed, ErrNotFollowed or ErrTooManyRedirects,
// a refused media type ErrContentTypeNotAccepted (unless l.AnyContentType),
// and a body over
// l.MaxBytes ErrBodyTooLarge.
//
// The text of every error Get returns never holds the request URL or a
// redirect target. Its own checks (arguments, URL, status, content type,
// body size) write text of this package. An error of net/http, requesting or
// reading the body, goes through an allowlist: its text is a redirect Get
// refused, a context error, a *net.OpError cut to 200 characters and quoted,
// or else a fixed text naming the step that failed. The text of a
// *net.OpError includes its cause, which through a proxy configured in c can
// quote certificate names; NewClient sets no proxy. errors.Is and errors.As
// still reach the cause (context.Canceled,
// context.DeadlineExceeded, ErrBlockedAddress, an error of c), but not the
// *url.Error that carried it; printing the cause itself prints net/http's
// text, which may hold the URL.
func Get(ctx context.Context, c *http.Client, rawURL string, mediaTypes []string, l Limits) ([]byte, http.Header, error) {
	if c == nil {
		return nil, nil, errors.New("safehttp: nil client")
	}
	if l.Timeout <= 0 {
		return nil, nil, fmt.Errorf("safehttp: timeout %v out of range", l.Timeout)
	}
	// MaxBytes+1 must not overflow: a negative limit reads nothing and an empty
	// body would pass as a success.
	if l.MaxBytes <= 0 || l.MaxBytes == math.MaxInt64 {
		return nil, nil, fmt.Errorf("safehttp: max bytes %d out of range", l.MaxBytes)
	}
	u, err := url.Parse(rawURL)
	if err != nil || !l.Allows(u) {
		return nil, nil, fmt.Errorf("safehttp: URL is not %s with a host and no userinfo", l.schemes())
	}

	timeout := l.Timeout
	if c.Timeout > 0 {
		// The client keeps its own deadline to itself, and the body is judged
		// by ctx below.
		timeout = min(timeout, c.Timeout)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, fetchError("", err)
	}
	// Callers may rely on Accept and Accept-Encoding being the same on every
	// request of a Get, redirects included, unless the client's CheckRedirect
	// or Transport changes them: a cache matching Vary does (RFC 9111 §4.1).
	req.Header.Set("Accept", strings.Join(mediaTypes, ", "))
	req.Header.Set("Accept-Encoding", "identity")

	client := *c
	next := c.CheckRedirect
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		// The caller's check runs first so that ours judge the URL actually
		// requested, even one it rewrote.
		if next != nil {
			if err := next(r, via); err != nil {
				return err
			}
		}
		if !l.Allows(r.URL) {
			return &checkError{text: "redirect to a URL that is not " + l.schemes() + " with a host and no userinfo", err: ErrRedirectTargetNotAllowed}
		}
		if l.Follow != nil && !l.Follow(u, r.URL) {
			return notFollowed
		}
		if len(via) > l.MaxRedirects {
			return &checkError{text: fmt.Sprintf("more than %d redirects", l.MaxRedirects), err: ErrTooManyRedirects}
		}
		return nil
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fetchError("", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, nil, &StatusError{Code: resp.StatusCode}
	}
	if !l.AnyContentType {
		mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if err != nil || !slices.ContainsFunc(mediaTypes, func(want string) bool { return strings.EqualFold(mt, want) }) {
			return nil, nil, &checkError{text: "safehttp: content type is not " + strings.Join(mediaTypes, " or "), err: ErrContentTypeNotAccepted}
		}
	}
	body, err := readBody(ctx, resp.Body, l.MaxBytes)
	if err != nil {
		return nil, nil, err
	}
	return body, resp.Header, nil
}

// readBody reads a body of at most limit bytes. One that ends once ctx is over is
// an error, since it may be only the part that arrived: a server that ends a
// chunked answer because its client left can end it in the regular way, and
// net/http then reports no error.
func readBody(ctx context.Context, body io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	switch {
	case err != nil:
		return nil, fetchError("reading body", err)
	case int64(len(data)) > limit:
		return nil, &checkError{text: fmt.Sprintf("safehttp: body over %d bytes", limit), err: ErrBodyTooLarge}
	case ctx.Err() != nil:
		return nil, fetchError("reading body", context.Cause(ctx))
	}
	return data, nil
}
