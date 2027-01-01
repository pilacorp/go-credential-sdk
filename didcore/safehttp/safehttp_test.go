package safehttp

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var limits = Limits{Timeout: 5 * time.Second, MaxRedirects: 3, MaxBytes: 1024}

func jsonServer(t *testing.T, tls bool, body string, hits *atomic.Int32) *httptest.Server {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	})
	s := httptest.NewUnstartedServer(h)
	if tls {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return s
}

// The httptest server listens on 127.0.0.1, so the dialer of NewClient must
// refuse it before any request reaches it.
func TestNewClientRefusesBlockedAddress(t *testing.T) {
	var hits atomic.Int32
	s := jsonServer(t, true, "{}", &hits)
	_, _, err := Get(context.Background(), NewClient(), s.URL, []string{"application/json"}, limits)
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("err = %v, want ErrBlockedAddress", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("server got %d requests, want 0", hits.Load())
	}
}

func TestGetRefusesRedirect(t *testing.T) {
	var plainHits, targetHits atomic.Int32
	plain := jsonServer(t, false, "{}", &plainHits)
	target := jsonServer(t, true, "{}", &targetHits)
	_, targetPort, _ := net.SplitHostPort(target.Listener.Addr().String())

	var hops atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/downgrade":
			http.Redirect(w, r, plain.URL, http.StatusFound)
			return
		case "/nohost":
			http.Redirect(w, r, "https://:"+targetPort+"/", http.StatusFound)
			return
		}
		// /hop/n redirects to /hop/n+1; the request after the last allowed
		// redirect must never arrive.
		hops.Add(1)
		var n int
		fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/hop/"), "%d", &n)
		http.Redirect(w, r, fmt.Sprintf("/hop/%d", n+1), http.StatusFound)
	}))
	t.Cleanup(s.Close)

	if _, _, err := Get(context.Background(), s.Client(), s.URL+"/downgrade", []string{"application/json"}, limits); !errors.Is(err, ErrRedirectTargetNotAllowed) {
		t.Errorf("redirect to http: err = %v, want ErrRedirectTargetNotAllowed", err)
	}
	if plainHits.Load() != 0 {
		t.Errorf("http server got %d requests, want 0", plainHits.Load())
	}

	// RFC 9110 §4.2.2: an https URI with an empty host is invalid; a client
	// dialing ":port" reaches the local host. Naming the test certificate makes
	// Get, not the TLS handshake, the check that refuses it.
	c := s.Client()
	c.Transport.(*http.Transport).TLSClientConfig.ServerName = "127.0.0.1"
	if _, _, err := Get(context.Background(), c, s.URL+"/nohost", []string{"application/json"}, limits); !errors.Is(err, ErrRedirectTargetNotAllowed) {
		t.Errorf("redirect to https without a host: err = %v, want ErrRedirectTargetNotAllowed", err)
	}
	if targetHits.Load() != 0 {
		t.Errorf("local server got %d requests, want 0", targetHits.Load())
	}

	if _, _, err := Get(context.Background(), s.Client(), s.URL+"/hop/0", []string{"application/json"}, limits); !errors.Is(err, ErrTooManyRedirects) {
		t.Errorf("too many redirects: err = %v, want ErrTooManyRedirects", err)
	}
	if got, want := hops.Load(), int32(limits.MaxRedirects+1); got != want {
		t.Errorf("server got %d requests, want %d", got, want)
	}
}

// Follow judges every hop against the URL Get was given, so a first redirect
// that stays on its origin cannot carry the fetch to another origin on the
// next.
func TestGetChecksEveryRedirect(t *testing.T) {
	var targetHits atomic.Int32
	target := jsonServer(t, true, "{}", &targetHits)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			http.Redirect(w, r, "/b", http.StatusFound)
		case "/b":
			http.Redirect(w, r, target.URL+"/c", http.StatusFound)
		}
	}))
	t.Cleanup(s.Close)
	l := limits
	var starts []string
	l.Follow = func(start, target *url.URL) bool {
		starts = append(starts, start.String())
		return start.Host == target.Host
	}
	if _, _, err := Get(context.Background(), s.Client(), s.URL+"/a", []string{"application/json"}, l); !errors.Is(err, ErrNotFollowed) {
		t.Errorf("err = %v, want ErrNotFollowed", err)
	}
	if want := []string{s.URL + "/a", s.URL + "/a"}; !slices.Equal(starts, want) {
		t.Errorf("Follow got start %q, want %q", starts, want)
	}
	if targetHits.Load() != 0 {
		t.Errorf("target got %d requests, want 0", targetHits.Load())
	}
}

// A fetch error leaves out the URL: a credential's uri may carry a token in
// its query, and a refused redirect's Location a password in its userinfo
// (RFC 3986 §7.5). The cause is kept.
func TestGetErrorOmitsURL(t *testing.T) {
	redirect := httptest.NewTLSServer(http.RedirectHandler("https://alice:SYNTHETIC_PW@status.example/x?token=SYNTHETIC_Q", http.StatusFound))
	t.Cleanup(redirect.Close)
	_, _, err := Get(context.Background(), redirect.Client(), redirect.URL, []string{"application/json"}, limits)
	if err == nil || strings.Contains(err.Error(), "SYNTHETIC") || !strings.Contains(err.Error(), "redirect to a URL that is not https") {
		t.Errorf("refused redirect: err = %v; want the refusal without the URL", err)
	}

	// net/http parses a Location before CheckRedirect sees it and quotes the
	// raw header when the parse fails.
	var hops atomic.Int32
	malformed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops.Add(1)
		w.Header().Set("Location", "https://alice:SYNTHETIC_PASSWORD@status.example/%zz?token=SYNTHETIC_QUERY_SECRET")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(malformed.Close)
	_, _, err = Get(context.Background(), malformed.Client(), malformed.URL, []string{"application/json"}, limits)
	if err == nil || strings.Contains(err.Error(), "SYNTHETIC") || hops.Load() != 1 {
		t.Errorf("malformed Location: err = %v after %d requests; want an error without the URL after 1", err, hops.Load())
	}

	// The test server listens on 127.0.0.1, which the dialer of NewClient refuses.
	var hits atomic.Int32
	s := jsonServer(t, true, "{}", &hits)
	_, _, err = Get(context.Background(), NewClient(), s.URL+"/?token=SYNTHETIC_Q", []string{"application/json"}, limits)
	if !errors.Is(err, ErrBlockedAddress) || strings.Contains(err.Error(), "SYNTHETIC") {
		t.Errorf("blocked address: err = %v; want ErrBlockedAddress without the URL", err)
	}
}

// A DNS error names the host, which can come from an unsigned token: any
// length, any script. Its text is cut and quoted, so a 1000-byte host or a
// right-to-left override cannot reach the caller's log as written.
func TestFetchErrorBoundsNetworkText(t *testing.T) {
	for name, host := range map[string]string{
		"long":     strings.Repeat("a", 1000) + ".example",
		"override": "issuer.example\u202egnp.exe",
	} {
		dnsErr := &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		err := fetchError("", &url.Error{Op: "Get", URL: "https://" + host + "/", Err: &net.OpError{Op: "dial", Net: "tcp", Err: dnsErr}})
		text := err.Error()
		if !strings.HasPrefix(text, `safehttp: Get: "dial tcp: lookup `) || len(text) > 300 || strings.ContainsRune(text, '\u202e') {
			t.Errorf("%s: text = %q (%d bytes)", name, text, len(text))
		}
		if !errors.Is(err, dnsErr) {
			t.Errorf("%s: errors.Is lost the DNS error", name)
		}
	}
}

// A JWK Set may be served as application/jwk-set+json (RFC 7517 §8.5) or as
// application/json, so a caller passes both: either is accepted, any other is
// refused, and both are sent as Accept.
func TestGetMediaTypes(t *testing.T) {
	var accept atomic.Value
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept.Store(r.Header.Get("Accept"))
		w.Header().Set("Content-Type", strings.TrimPrefix(r.URL.Path, "/"))
		fmt.Fprint(w, "{}")
	}))
	t.Cleanup(s.Close)
	types := []string{"application/jwk-set+json", "application/json"}
	for _, ct := range []string{"application/jwk-set+json", "application/JSON"} {
		if _, _, err := Get(context.Background(), s.Client(), s.URL+"/"+ct, types, limits); err != nil {
			t.Errorf("Content-Type %s: err = %v", ct, err)
		}
	}
	if got := accept.Load(); got != "application/jwk-set+json, application/json" {
		t.Errorf("Accept = %q", got)
	}
	_, _, err := Get(context.Background(), s.Client(), s.URL+"/text/html", types, limits)
	if !errors.Is(err, ErrContentTypeNotAccepted) || err.Error() != "safehttp: content type is not application/jwk-set+json or application/json" {
		t.Errorf("Content-Type text/html: err = %v", err)
	}
	// AnyContentType skips only the Content-Type check: Accept is still sent.
	accept.Store("")
	lax := limits
	lax.AnyContentType = true
	if _, _, err := Get(context.Background(), s.Client(), s.URL+"/text/html", types, lax); err != nil {
		t.Errorf("Content-Type text/html with AnyContentType: err = %v", err)
	}
	if got := accept.Load(); got != "application/jwk-set+json, application/json" {
		t.Errorf("Accept with AnyContentType = %q", got)
	}
}

func TestGetRefusesBodyOverCap(t *testing.T) {
	var hits atomic.Int32
	s := jsonServer(t, true, strings.Repeat("a", int(limits.MaxBytes)+1), &hits)
	if _, _, err := Get(context.Background(), s.Client(), s.URL, []string{"application/json"}, limits); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("err = %v, want ErrBodyTooLarge", err)
	}
}

// A server may send gzip although Get asks for identity. Empty deflate blocks
// decompress to nothing, so with transparent decompression the cap is never
// reached and only l.Timeout ends the read; counting the bytes sent ends it.
func TestGetRefusesCompressedBodyOverCap(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		for r.Context().Err() == nil {
			// Each Flush writes one empty stored block, 5 bytes on the wire.
			if err := gz.Flush(); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}))
	t.Cleanup(s.Close)
	l := limits
	l.MaxBytes = 64
	_, _, err := Get(context.Background(), s.Client(), s.URL, []string{"application/json"}, l)
	if err == nil || errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "body over") {
		t.Fatalf("err = %v, want the byte cap error before the timeout", err)
	}
}

// draft-ietf-oauth-sd-jwt-vc-19 §3 (HTTPS only), RFC 9110 §4.2.2 (an https
// URI with an empty host is invalid) and §4.2.4 (a recipient SHOULD treat
// userinfo as an error): refused before any request, whatever the client.
// AllowHTTP relaxes the scheme only.
func TestGetRefusesURL(t *testing.T) {
	var hits atomic.Int32
	plain := jsonServer(t, false, "{}", &hits)
	s := jsonServer(t, true, "{}", &hits)
	c := s.Client()
	// Name the test certificate, so the empty host is refused by Get rather
	// than by the TLS handshake.
	c.Transport.(*http.Transport).TLSClientConfig.ServerName = "127.0.0.1"
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	_, plainPort, _ := net.SplitHostPort(plain.Listener.Addr().String())
	for _, u := range []string{plain.URL, "https://:" + port + "/", "https://user:pass@127.0.0.1:" + port + "/"} {
		if _, _, err := Get(context.Background(), c, u, []string{"application/json"}, limits); err == nil {
			t.Errorf("Get(%s): err = nil", u)
		}
	}
	httpLimits := limits
	httpLimits.AllowHTTP = true
	for _, u := range []string{"http://:" + plainPort + "/", "http://user:pass@127.0.0.1:" + plainPort + "/"} {
		if _, _, err := Get(context.Background(), plain.Client(), u, []string{"application/json"}, httpLimits); err == nil {
			t.Errorf("Get(%s) with AllowHTTP: err = nil", u)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("servers got %d requests, want 0", n)
	}
}

// draft-ietf-oauth-sd-jwt-vc-19 §3: each retrieval is time-bound, the body
// included.
func TestGetTimesOutStalledBody(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, "{")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
			fmt.Fprint(w, "}")
		}
	}))
	t.Cleanup(s.Close)
	l := limits
	l.Timeout = 200 * time.Millisecond
	if _, _, err := Get(context.Background(), s.Client(), s.URL, []string{"application/json"}, l); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
}

// cutBody answers with the start of a body, and ends it in the regular way once
// the request is over: what net/http hands on when a server that sees its client
// leave ends a chunked answer.
type cutBody struct{}

func (cutBody) RoundTrip(req *http.Request) (*http.Response, error) {
	rest := readerFunc(func([]byte) (int, error) {
		<-req.Context().Done()
		return 0, io.EOF
	})
	return &http.Response{
		StatusCode: http.StatusOK, Request: req, ContentLength: -1,
		Header: http.Header{"Content-Type": {"application/json"}},
		Body:   io.NopCloser(io.MultiReader(strings.NewReader("{}"), rest)),
	}, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// The part of a body that arrived before the deadline is never handed on as the
// body, whoever set the deadline.
func TestGetRefusesABodyCutOffByTheDeadline(t *testing.T) {
	const short = 20 * time.Millisecond
	long, brief := limits, limits
	long.Timeout, brief.Timeout = time.Hour, short
	soon, cancel := context.WithTimeout(context.Background(), short)
	defer cancel()
	for name, tt := range map[string]struct {
		ctx    context.Context
		client *http.Client
		limits Limits
	}{
		"limits":  {context.Background(), &http.Client{Transport: cutBody{}}, brief},
		"client":  {context.Background(), &http.Client{Transport: cutBody{}, Timeout: short}, long},
		"context": {soon, &http.Client{Transport: cutBody{}}, long},
	} {
		body, _, err := Get(tt.ctx, tt.client, "https://a.example", []string{"application/json"}, tt.limits)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %q, %v, want context.DeadlineExceeded", name, body, err)
		}
	}

	// A body of exactly the limit that ends in time is whole.
	whole := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
	})
	exact := long
	exact.MaxBytes = 2
	if body, _, err := Get(context.Background(), &http.Client{Transport: whole}, "https://a.example", []string{"application/json"}, exact); err != nil || string(body) != "{}" {
		t.Errorf("a body of the limit: %q, %v", body, err)
	}

	// A body over the limit is too large, whether it was cut off or not.
	late := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp, err := cutBody{}.RoundTrip(req)
		resp.Body = io.NopCloser(io.MultiReader(resp.Body, strings.NewReader("more")))
		return resp, err
	})
	brief.MaxBytes = 2
	if _, _, err := Get(context.Background(), &http.Client{Transport: late}, "https://a.example", []string{"application/json"}, brief); !errors.Is(err, ErrBodyTooLarge) {
		t.Errorf("over the limit after the deadline: %v, want ErrBodyTooLarge", err)
	}
}

func TestSameOrigin(t *testing.T) {
	must := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://a.example/x", "https://A.EXAMPLE/y", true},
		{"https://a.example/x", "https://a.example:443/y", true},
		{"http://a.example/x", "http://a.example:80/y", true},
		{"https://a.example/x", "https://a.example:8443/y", false},
		{"https://a.example/x", "https://b.example/y", false},
		{"https://a.example/x", "http://a.example/y", false},
		{"http://a.example:80/x", "https://a.example:80/y", false},
	} {
		if got := SameOrigin(must(tc.a), must(tc.b)); got != tc.want {
			t.Errorf("SameOrigin(%q, %q) = %v; want %v", tc.a, tc.b, got, tc.want)
		}
	}
	if SameOrigin(nil, must("https://a.example")) || SameOrigin(must("https://a.example"), nil) {
		t.Error("SameOrigin with nil URL = true; want false")
	}
}
