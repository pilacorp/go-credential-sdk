package didcore

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/didcore/safehttp"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// DID Resolution §9.1: "All HTTPS bindings MUST use TLS".
func TestNewHTTPResolverRefusesAnEndpointThatIsNotHTTPS(t *testing.T) {
	for _, u := range []string{
		"http://resolver.example",
		"https://",
		"https://user@resolver.example",
		"https://resolver.example?a=b",
		"https://resolver.example#f",
		"https://resolver.example/a b",
		"not a url",
	} {
		if _, err := NewHTTPResolver(u, nil); !errors.Is(err, jose.ErrInvalidArgument) {
			t.Errorf("%q: err = %v; want jose.ErrInvalidArgument", u, err)
		}
	}
}

// Resolve reads the status by the table of §9.1: a document is returned as
// it came, a status that speaks of the DID is a ResolutionError, and any
// other status is a failed request. It sends the Accept forms, appends the
// percent-encoded DID, trims the endpoint's final "/" and follows a redirect
// only on the origin of the endpoint.
func TestHTTPResolverResolve(t *testing.T) {
	var gotAccept, gotPath string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/1.0/identifiers/did:nda:"
		gotAccept, gotPath = r.Header.Get("Accept"), r.URL.EscapedPath()
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, prefix) {
		case "ok":
			w.Header().Set("Content-Type", "application/did")
			w.Write([]byte(`{"id":"did:nda:ok"}`))
		case "a%2Fb":
			w.Header().Set("Content-Type", "application/did")
			w.Write([]byte(`{"id":"did:nda:a%2Fb"}`))
		case "redir":
			http.Redirect(w, r, prefix+"ok", http.StatusFound)
		case "off":
			http.Redirect(w, r, "https://other.example/1.0/identifiers/ok", http.StatusFound)
		case "notfound":
			w.WriteHeader(http.StatusNotFound)
		case "gone":
			w.WriteHeader(http.StatusGone)
		case "refused":
			w.WriteHeader(http.StatusBadRequest)
		case "notimplemented":
			w.WriteHeader(http.StatusNotImplemented)
		case "failed":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	// The trailing "/" of the endpoint is not part of the path.
	h, err := NewHTTPResolver(srv.URL+"/1.0/identifiers/", srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	body, err := h.Resolve(context.Background(), "did:nda:ok")
	if err != nil || string(body) != `{"id":"did:nda:ok"}` {
		t.Fatalf("Resolve ok = %q, %v", body, err)
	}
	if !strings.HasPrefix(gotAccept, "application/did-resolution,") {
		t.Errorf("Accept = %q; want application/did-resolution first", gotAccept)
	}

	body, err = h.Resolve(context.Background(), "did:nda:a%2Fb")
	if err != nil || string(body) != `{"id":"did:nda:a%2Fb"}` {
		t.Fatalf("Resolve escaped = %q, %v", body, err)
	}
	if want := "/1.0/identifiers/did:nda:a%252Fb"; gotPath != want {
		t.Errorf("escaped DID path = %q; want %q", gotPath, want)
	}

	if _, err := h.Resolve(context.Background(), "did:nda:redir"); err != nil {
		t.Errorf("same-origin redirect: err = %v; want the document", err)
	}
	if _, err := h.Resolve(context.Background(), "did:nda:off"); !errors.Is(err, safehttp.ErrNotFollowed) {
		t.Errorf("off-origin redirect: err = %v; want safehttp.ErrNotFollowed", err)
	}

	for _, tc := range []struct {
		did  string
		want Answer
	}{
		{"did:nda:notfound", AnswerNotFound},
		{"did:nda:gone", AnswerDeactivated},
		{"did:nda:refused", AnswerRefused},
		{"did:nda:notimplemented", AnswerRefused},
	} {
		_, err := h.Resolve(context.Background(), tc.did)
		var re *ResolutionError
		if !errors.As(err, &re) || re == nil || re.Answer != tc.want {
			t.Errorf("%s: err = %v; want ResolutionError %d", tc.did, err, tc.want)
			continue
		}
		if tc.want == AnswerNotFound && (re.Said != "status 404" || !strings.Contains(re.Error(), "status 404")) {
			t.Errorf("%s: ResolutionError = %q (%q); want said and text to name status 404", tc.did, re.Error(), re.Said)
		}
	}

	_, err = h.Resolve(context.Background(), "did:nda:failed")
	var status *safehttp.StatusError
	var re *ResolutionError
	if !errors.As(err, &status) || status.Code != http.StatusInternalServerError {
		t.Errorf("failed: err = %v; want a 500 StatusError", err)
	}
	if errors.As(err, &re) {
		t.Errorf("failed: err = %v is a ResolutionError; a 500 says nothing of the DID", err)
	}

	// The default client refuses a loopback address, so a resolver there
	// needs a client of the deployment.
	h, err = NewHTTPResolver(srv.URL+"/1.0/identifiers", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Resolve(context.Background(), "did:nda:ok"); !errors.Is(err, safehttp.ErrBlockedAddress) {
		t.Errorf("nil client to loopback: err = %v; want safehttp.ErrBlockedAddress", err)
	}
}
