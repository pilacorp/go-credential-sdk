package verificationmethod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"
)

func TestHTTPResolver404ReturnsErrDIDNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()
	r := NewHTTPResolver(srv.URL, WithHTTPClient(srv.Client()))
	_, err := r.ResolveDocument(context.Background(), "did:example:missing")
	if !errors.Is(err, ErrDIDNotFound) {
		t.Errorf("404: err = %v; want ErrDIDNotFound", err)
	}
}

func TestHTTPResolver410ReturnsErrDIDNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "gone", http.StatusGone)
	}))
	defer srv.Close()
	r := NewHTTPResolver(srv.URL, WithHTTPClient(srv.Client()))
	_, err := r.ResolveDocument(context.Background(), "did:example:deactivated")
	if !errors.Is(err, ErrDIDNotFound) {
		t.Errorf("410: err = %v; want ErrDIDNotFound", err)
	}
}

func TestHTTPResolver500IsNotErrDIDNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}))
	defer srv.Close()
	r := NewHTTPResolver(srv.URL, WithHTTPClient(srv.Client()))
	_, err := r.ResolveDocument(context.Background(), "did:example:123")
	if err == nil {
		t.Fatal("500: expected an error")
	}
	if errors.Is(err, ErrDIDNotFound) {
		t.Error("500: err should not be ErrDIDNotFound")
	}
}

func TestHTTPResolverConnectionRefusedIsNotErrDIDNotFound(t *testing.T) {

	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	r := NewHTTPResolver(url)
	_, err := r.ResolveDocument(context.Background(), "did:example:123")
	if err == nil {
		t.Fatal("connection refused: expected an error")
	}
	if errors.Is(err, ErrDIDNotFound) {
		t.Error("connection refused: err should not be ErrDIDNotFound")
	}
}

// Callers log these errors: the resolver URL can hold an API key, and a DID or a
// status line can be as long as its sender likes.
func TestHTTPResolver_ErrorsLeaveOutTheURLAndStayShort(t *testing.T) {
	const key = "s3cret-api-key"
	did := "did:example:" + strings.Repeat("a", 200<<10)

	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	longStatus := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusBadGateway, Status: "502 " + strings.Repeat("x", 1<<20),
			Header: http.Header{}, Body: http.NoBody, Request: r,
		}, nil
	})}

	brokenBody := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK, Status: "200 OK", Header: http.Header{}, Request: r,
			Body: io.NopCloser(iotest.ErrReader(errors.New("malformed trailer " + strings.Repeat("x", 1<<20)))),
		}, nil
	})}
	redStatus := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusBadGateway, Status: "502 \x1b[31mred", Header: http.Header{}, Body: http.NoBody, Request: r,
		}, nil
	})}

	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://example.test:bad"+r.URL.Path)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()

	for name, tc := range map[string]struct {
		resolver *HTTPResolver
		want     string
	}{
		"a key where the scheme belongs": {NewHTTPResolver(key + ":@example.test"), "does not start with http://"},
		"a key before a path":            {NewHTTPResolver(key + ":/v3"), "does not start with http://"},
		"a redirect that does not parse": {NewHTTPResolver(redirect.URL + "/" + key), "redirects to a URL that is not valid"},
		"a body that breaks off":         {NewHTTPResolver("https://example.test/"+key, WithHTTPClient(brokenBody)), "malformed trailer xxx"},
		"a status with an escape":        {NewHTTPResolver("https://example.test/"+key, WithHTTPClient(redStatus)), `502 \u001b[31mred`},
		"refused port":                   {NewHTTPResolver(closed.URL + "/" + key), "connection refused"},
		"a URL that does not parse":      {NewHTTPResolver("https://user:" + key + "%zz@example.test"), "the URL is not valid"},
		"a long status":                  {NewHTTPResolver("https://example.test/"+key, WithHTTPClient(longStatus)), "502 xxx"},
	} {
		_, err := tc.resolver.ResolveDocument(context.Background(), did)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		text := err.Error()
		if strings.Contains(text, key) || len(text) > 2<<10 || !strings.Contains(text, tc.want) {
			t.Errorf("%s: %d bytes, want %q and not the key: %.300s", name, len(text), tc.want, text)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func serve(t *testing.T, body string) *HTTPResolver {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return NewHTTPResolver(srv.URL, WithHTTPClient(srv.Client()))
}

// A DID Resolution Result (DID Resolution §7), which a §9.1 resolver may send
// instead of the document, is unwrapped, and one that says deactivated (§4.4)
// is ErrDIDNotFound. Before, a result decoded as an empty document.
func TestHTTPResolver_ReadsAResolutionResult(t *testing.T) {
	const did = "did:example:abc"
	doc, err := serve(t, `{"didDocument":{"id":"`+did+`"},"didResolutionMetadata":{},"didDocumentMetadata":{}}`).
		ResolveDocument(context.Background(), did)
	if err != nil || doc.ID != did {
		t.Fatalf("doc = %+v, err = %v; want the wrapped document", doc, err)
	}
	_, err = serve(t, `{"didDocument":null,"didDocumentMetadata":{"deactivated":true}}`).
		ResolveDocument(context.Background(), did)
	if !errors.Is(err, ErrDIDNotFound) {
		t.Fatalf("deactivated: err = %v, want ErrDIDNotFound", err)
	}

	result := func(errJSON string) string {
		return `{"didDocument":null,"didResolutionMetadata":{"error":` + errJSON + `}}`
	}
	badMetadata := func(errType string) string {
		return `{"didDocument":null,"didDocumentMetadata":[],"didResolutionMetadata":{"error":{"type":"https://www.w3.org/ns/did#` + errType + `"}}}`
	}
	withDeactivated := func(value string) string {
		return `{"id":"` + did + `","didDocumentMetadata":{"deactivated":` + value + `}}`
	}
	for _, tc := range []struct {
		name string
		body string
		want error
	}{
		{"NOT_FOUND", result(`{"type":"https://www.w3.org/ns/did#NOT_FOUND"}`), ErrDIDNotFound},
		{"INVALID_DID", result(`{"type":"https://www.w3.org/ns/did#INVALID_DID"}`), ErrDIDNotSupported},
		{"METHOD_NOT_SUPPORTED", result(`{"type":"https://www.w3.org/ns/did#METHOD_NOT_SUPPORTED"}`), ErrDIDNotSupported},
		{"INTERNAL_ERROR", result(`{"type":"https://www.w3.org/ns/did#INTERNAL_ERROR"}`), nil},
		{"another namespace", result(`{"type":"https://evil.example/NOT_FOUND"}`), nil},
		{"no namespace", result(`{"type":"NOT_FOUND"}`), nil},
		{"bare keyword", result(`"notFound"`), nil},

		{"NOT_FOUND, bad metadata", badMetadata("NOT_FOUND"), ErrDIDNotFound},
		{"INVALID_DID, bad metadata", badMetadata("INVALID_DID"), ErrDIDNotSupported},
		{"INTERNAL_ERROR, bad metadata", badMetadata("INTERNAL_ERROR"), nil},
		{"deactivated is a string", withDeactivated(`"true"`), ErrInvalidDocument},
		{"deactivated is a number", withDeactivated(`1`), ErrInvalidDocument},
		{"deactivated is null", withDeactivated(`null`), ErrInvalidDocument},
		{"deactivated in the didDocument", `{"didDocument":` + withDeactivated(`true`) + `}`, ErrDIDNotFound},
		{"a string in the didDocument", `{"didDocument":` + withDeactivated(`"true"`) + `}`, ErrInvalidDocument},
	} {
		_, err := serve(t, tc.body).ResolveDocument(context.Background(), did)
		if err == nil {
			t.Fatalf("%s: no error", tc.name)
		}
		for _, sentinel := range []error{ErrDIDNotFound, ErrDIDNotSupported, ErrInvalidDocument} {
			if errors.Is(err, sentinel) != (sentinel == tc.want) {
				t.Fatalf("%s: err = %v, want %v", tc.name, err, tc.want)
			}
		}
	}
}

// A body over 1 MiB is a failed retrieval, as for didresolver, and one that
// does not decode is ErrInvalidDocument; neither error quotes the body.
func TestHTTPResolver_RefusesAnOversizedOrBrokenBody(t *testing.T) {
	_, err := serve(t, `{"id":"did:example:abc","x":"`+strings.Repeat("a", 1<<20)+`"}`).ResolveDocument(context.Background(), "did:example:abc")
	if err == nil || errors.Is(err, ErrInvalidDocument) || !strings.Contains(err.Error(), "over") {
		t.Fatalf("over 1 MiB: err = %v, want the size refusal", err)
	}
	_, err = serve(t, `secret-bytes`).ResolveDocument(context.Background(), "did:example:abc")
	if !errors.Is(err, ErrInvalidDocument) || strings.Contains(err.Error(), "secret-bytes") {
		t.Fatalf("not JSON: err = %v, want ErrInvalidDocument quoting nothing of the body", err)
	}
}

// What a JWK writes back reads back the same, is valid UTF-8, and is not
// grown by HTML escaping.
func TestJWK_WritesItsMembersBackAsRead(t *testing.T) {
	var j JWK
	in := "{\"KTY\":\"RSA\",\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AA\",\"y\":\"AA\",\"kid\":\"<&>\",\"note\":\"k\xff\"}"
	if err := json.Unmarshal([]byte(in), &j); err != nil {
		t.Fatal(err)
	}
	b, err := j.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var again JWK
	if err := json.Unmarshal(b, &again); err != nil {
		t.Fatal(err)
	}
	if again.Kty != "EC" || !utf8.Valid(b) || !strings.Contains(string(b), `"kid":"<&>"`) {
		t.Fatalf("written %q; read back kty %q", b, again.Kty)
	}
}

// HTTPResolver reads a response as digitalcredential's didresolver does, so
// a shape encoding/json alone would read another way is ErrInvalidDocument.
func TestHTTPResolver_ReadsTheJSONAsDidresolverDoes(t *testing.T) {
	const did = "did:example:abc"
	vm := func(members string) string {
		return `{"id":"` + did + `","verificationMethod":[{` + members + `}],"assertionMethod":["` + did + `#k1"]}`
	}
	good := `"id":"` + did + `#k1","type":"JsonWebKey2020","controller":"` + did + `","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}`
	if doc, err := serve(t, vm(good)).ResolveDocument(context.Background(), did); err != nil || len(doc.VerificationMethod) != 1 {
		t.Fatalf("conforming document: doc = %+v, err = %v", doc, err)
	}
	for name, body := range map[string]string{
		"a name twice":        vm(good + `,"controller":"did:example:other"`),
		"invalid UTF-8":       vm(good + ",\"note\":\"k\xff\""),
		"method ID":           vm(strings.Replace(good, `"id"`, `"ID"`, 1)),
		"method without type": vm(strings.Replace(good, `"type":"JsonWebKey2020",`, ``, 1)),
		"controller null":     vm(strings.Replace(good, `"controller":"`+did+`"`, `"controller":null`, 1)),
		"publicKeyJwk null":   vm(`"id":"` + did + `#k1","type":"JsonWebKey2020","controller":"` + did + `","publicKeyJwk":null`),
		"JWK kty null":        vm(strings.Replace(good, `"kty":"EC"`, `"kty":null`, 1)),
		"two values":          vm(good) + `{}`,
	} {
		if _, err := serve(t, body).ResolveDocument(context.Background(), did); !errors.Is(err, ErrInvalidDocument) {
			t.Errorf("%s: err = %v, want ErrInvalidDocument", name, err)
		}
	}
}

// A member whose name differs only in case from one the SDK reads is
// ignored, as didresolver ignores it (RFC 7517 §4 for a JWK), where
// encoding/json alone would read it in place of the member.
func TestHTTPResolver_IgnoresCaseVariantNames(t *testing.T) {
	const did = "did:example:abc"
	body := `{"id":"` + did + `","Controller":"did:example:other","verificationMethod":[{"id":"` + did + `#k1","type":"JsonWebKey2020","controller":"` + did + `",` +
		`"publicKeyJwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA","KTY":"RSA"},"ID":"did:example:other#k"}],"assertionMethod":["` + did + `#k1"]}`
	doc, err := serve(t, body).ResolveDocument(context.Background(), did)
	if err != nil {
		t.Fatal(err)
	}
	vm := doc.VerificationMethod[0]
	if doc.Controller != nil || vm.ID != did+"#k1" || vm.PublicKeyJwk.Kty != "EC" {
		t.Fatalf("controller %v, method id %q, kty %q: a case variant was read", doc.Controller, vm.ID, vm.PublicKeyJwk.Kty)
	}

	_, err = serve(t, `{"DIDDocument":{"id":"`+did+`"}}`).ResolveDocument(context.Background(), did)
	if !errors.Is(err, ErrInvalidDocument) {
		t.Fatalf("err = %v: a DIDDocument member was read as the result's document", err)
	}
}

// HTTP 400 and 501 refuse the DID (DID Resolution §9.1).
func TestHTTPResolver_400And501RefuseTheDID(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusNotImplemented} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		}))
		_, err := NewHTTPResolver(srv.URL, WithHTTPClient(srv.Client())).ResolveDocument(context.Background(), "did:example:abc")
		srv.Close()
		if !errors.Is(err, ErrDIDNotSupported) {
			t.Fatalf("%d: err = %v, want ErrDIDNotSupported", status, err)
		}
	}
}

// The document of another DID, bare or in a result, is no answer for the DID
// asked, as didresolver holds it.
func TestHTTPResolver_RefusesTheDocumentOfAnotherDID(t *testing.T) {
	for _, body := range []string{
		`{"didDocument":{"id":"did:example:other"}}`,
		`{"id":"did:example:other"}`,
	} {
		_, err := serve(t, body).ResolveDocument(context.Background(), "did:example:issuer")
		if !errors.Is(err, ErrInvalidDocument) {
			t.Errorf("%s: err = %v, want ErrInvalidDocument", body, err)
		}
	}
}

// Whoever wrote the document chose its numbers and member names; encoding/json
// quotes them.
func TestHTTPResolver_ADecodeErrorQuotesNothingOfTheDocument(t *testing.T) {
	const did = "did:example:x"
	digits := strings.Repeat("9", 1<<19)
	for name, tc := range map[string]struct{ member, value string }{
		"a number":                   {"controller", digits},
		"a number in a list":         {"controller", "[" + digits + "]"},
		"a number in the metadata":   {"didDocumentMetadata", `{"x":` + digits + "}"},
		"a name above such a number": {"didDocumentMetadata", `{"SECRET\nname":{"y":1e999}}`},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"id":%q,%q:%s}`, did, tc.member, tc.value)
		}))
		_, err := NewHTTPResolver(srv.URL).ResolveDocument(context.Background(), did)
		srv.Close()
		var typeErr *json.UnmarshalTypeError
		if !errors.Is(err, ErrInvalidDocument) || !errors.As(err, &typeErr) {
			t.Errorf("%s: err = %.300v, want ErrInvalidDocument and the cause", name, err)
			continue
		}
		if want := ErrInvalidDocument.Error() + ": member \"" + tc.member + "\" does not decode as float64"; err.Error() != want {
			t.Errorf("%s: err = %.300v, want %s", name, err, want)
		}
	}
}
