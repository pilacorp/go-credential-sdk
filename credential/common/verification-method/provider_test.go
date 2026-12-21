package verificationmethod

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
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
	doc, err = serve(t, `{"id":"`+did+`","didDocumentMetadata":{"deactivated":"true"}}`).ResolveDocument(context.Background(), did)
	if err != nil || doc.ID != did {
		t.Fatalf("deactivated as a string: doc = %+v, err = %v; want the document", doc, err)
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
