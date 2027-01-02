package verificationmethod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf8"
)

// TC-05: HTTPResolver wraps 404 and 410 as ErrDIDNotFound; a non-404 failure
// (such as 500 or a refused connection) is not ErrDIDNotFound.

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
	// A server that is started and immediately closed gives a refused connection.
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
	// The §9.1 table, as didresolver reads it: NOT_FOUND is not found, the
	// types of 400 and 501 refuse the DID, anything else (another type, a type
	// outside the §8 namespace, a bare keyword) is a failed retrieval.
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
		// The resolver's own error answers before a fault in the document metadata.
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

// A method that is not conforming makes the document not decode (CID 1.0
// §1.3, §3.3): a revoked or expires value that is not an XML Schema
// dateTimeStamp (CID 1.0 §2.2), null included, or a controller that is not a
// string. A well-formed document decodes and keeps its times through a JSON
// round trip.
func TestVerificationMethodEntry_NonConformingMethodFailsTheDocument(t *testing.T) {
	for name, vm := range map[string]string{
		"date without time": `{"id":"did:example:abc#k1","controller":"did:example:abc","expires":"2027-01-01"}`,
		"zone past +14:00":  `{"id":"did:example:abc#k1","controller":"did:example:abc","expires":"2027-01-01T00:00:00+14:30"}`,
		"null revoked":      `{"id":"did:example:abc#k1","controller":"did:example:abc","revoked":null}`,
		"numeric revoked":   `{"id":"did:example:abc#k1","controller":"did:example:abc","revoked":12345}`,
		"array controller":  `{"id":"did:example:abc#k1","controller":["did:example:abc"]}`,
	} {
		var doc DIDDocument
		if err := json.Unmarshal([]byte(`{"id":"did:example:abc","verificationMethod":[`+vm+`]}`), &doc); err == nil {
			t.Fatalf("%s: the document decoded", name)
		}
	}
	var doc DIDDocument
	if err := json.Unmarshal([]byte(`{"id":"did:example:abc","verificationMethod":[
		{"id":"did:example:abc#k1","type":"Multikey","controller":"did:example:abc","expires":"2030-01-01T00:00:00+07:00","revoked":"2029-01-01T00:00:00.123Z"}]}`), &doc); err != nil {
		t.Fatalf("well-formed: %v", err)
	}
	b, _ := json.Marshal(doc)
	var again DIDDocument
	if err := json.Unmarshal(b, &again); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if !again.VerificationMethod[0].Expires.Equal(*doc.VerificationMethod[0].Expires) || !again.VerificationMethod[0].Revoked.Equal(*doc.VerificationMethod[0].Revoked) {
		t.Fatal("the times changed through a round trip")
	}
}

// A JWK read and written back keeps its other members, which jose reads, and
// the mark of any private member (CID 1.0 §2.2.3), never its value.
func TestJWK_RoundTripKeepsMembersAndThePrivateMark(t *testing.T) {
	for name, tc := range map[string]struct {
		members     string
		wantPrivate bool
	}{
		"alg, key_ops and use": {`"alg":"ES256K","key_ops":["verify"],"use":"enc"`, false},
		"d":                    {`"d":"c2VjcmV0"`, true},
		"RSA p":                {`"p":"c2VjcmV0"`, true},
		"oct k":                {`"k":"c2VjcmV0"`, true},
		"null d":               {`"d":null`, true},
		"upper-case D":         {`"D":"AA"`, false}, // names are case-sensitive (RFC 7517 §4)
	} {
		t.Run(name, func(t *testing.T) {
			var vm VerificationMethodEntry
			in := `{"id":"did:example:abc#k1","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA",` + tc.members + `}}`
			if err := json.Unmarshal([]byte(in), &vm); err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(vm)
			if err != nil {
				t.Fatal(err)
			}
			var again VerificationMethodEntry
			if err := json.Unmarshal(b, &again); err != nil {
				t.Fatal(err)
			}
			if (tc.wantPrivate && strings.Contains(string(b), "c2VjcmV0")) || again.PublicKeyJwk.hasPrivate != tc.wantPrivate {
				t.Fatalf("written %s; private mark = %v, want %v", b, again.PublicKeyJwk.hasPrivate, tc.wantPrivate)
			}
			if !tc.wantPrivate && !strings.Contains(string(b), tc.members) {
				t.Fatalf("written %s; want the members %s kept", b, tc.members)
			}
		})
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

// A refusal says once that the document is invalid, and quotes no id of it.
func TestHTTPResolver_SaysOnceWhatIsInvalid(t *testing.T) {
	for _, members := range []string{
		`"keyAgreement":{"secret":1}`,
		`"assertionMethod":[{"id":"#secret","type":"T","controller":"c"},{"id":"//example:a#secret","type":"U","controller":"c"}]`,
	} {
		_, err := serve(t, `{"id":"did:example:a",`+members+`}`).ResolveDocument(t.Context(), "did:example:a")
		if !errors.Is(err, ErrInvalidDocument) || strings.Count(err.Error(), ErrInvalidDocument.Error()) != 1 || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: err = %v", members, err)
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
	// A result names its document didDocument, as written (DID Resolution
	// §7): under DIDDocument it is not the document, so the body is read as a
	// document with no id, which is not the DID's.
	_, err = serve(t, `{"DIDDocument":{"id":"`+did+`"}}`).ResolveDocument(context.Background(), did)
	if !errors.Is(err, ErrInvalidDocument) {
		t.Fatalf("err = %v: a DIDDocument member was read as the result's document", err)
	}
}

// jsonNames lists the members of an embedded struct, or pointer to one, as
// encoding/json reads them.
func TestJSONNames_Embedded(t *testing.T) {
	type inner struct {
		A string `json:"a"`
	}
	type outer struct {
		*inner
		B string `json:"b"`
	}
	if got := jsonNames(reflect.TypeOf(outer{})); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("names = %v, want [a b]", got)
	}
}

// CID 1.0 §2.2: no proof verifies "at or after the time of expiration".
func TestExpiredAt_Boundary(t *testing.T) {
	exp := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	vm := VerificationMethodEntry{Expires: &exp}
	if vm.ExpiredAt(exp.Add(-time.Nanosecond)) || !vm.ExpiredAt(exp) {
		t.Fatal("a method is expired at exactly its expires instant and not before")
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
