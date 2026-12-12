package processor

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pilacorp/json-gold/ld"
)

// NotWellFormed tells a document that is not well-formed JSON-LD from a
// failure that says nothing about it. The first group is what VC Data Model
// 2.0 §5.2 and JSON-LD safe mode refuse; the second is every fetch failure and
// limit ExpandJSONLD reports, each through the error it really returns.
func TestNotWellFormed(t *testing.T) {
	const v2 = "https://www.w3.org/ns/credentials/v2"
	doc := func(with map[string]interface{}) map[string]interface{} {
		d := map[string]interface{}{
			"@context": []interface{}{v2}, "type": []interface{}{"VerifiableCredential"},
			"issuer": "did:example:issuer", "credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		}
		for k, v := range with {
			d[k] = v
		}
		return d
	}
	withContext := func(ctx interface{}) map[string]interface{} {
		return doc(map[string]interface{}{"@context": []interface{}{v2, ctx}})
	}
	// served answers every context request with body(r), through the test client.
	served := func(body func(w http.ResponseWriter, r *http.Request)) func(t *testing.T) map[string]interface{} {
		return func(t *testing.T) map[string]interface{} {
			srv := contextServer(t, body)
			useTestClient(t, srv)
			return withContext(srv.URL + "/")
		}
	}
	// A context json-gold loads while it walks the document: that of a type
	// and that of a property. Their failures arrive wrapped once more.
	const term = "https://example.org/#t"
	typeScoped := func(scoped interface{}) map[string]interface{} {
		d := withContext(map[string]interface{}{"Scoped": map[string]interface{}{"@id": term, "@context": scoped}})
		d["credentialSubject"] = map[string]interface{}{"type": "Scoped"}
		return d
	}
	propertyScoped := func(scoped interface{}) map[string]interface{} {
		d := withContext(map[string]interface{}{"scoped": map[string]interface{}{"@id": term, "@context": scoped}})
		d["credentialSubject"] = map[string]interface{}{"scoped": map[string]interface{}{"id": "did:example:s"}}
		return d
	}
	status := func(code int, body string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/ld+json")
			w.WriteHeader(code)
			_, _ = fmt.Fprint(w, body)
		}
	}
	servedIn := func(place func(interface{}) map[string]interface{}, body func(http.ResponseWriter, *http.Request)) func(*testing.T) map[string]interface{} {
		return func(t *testing.T) map[string]interface{} {
			srv := contextServer(t, body)
			useTestClient(t, srv)
			return place(srv.URL + "/")
		}
	}
	const gatewayPage = `{"error":"rate limited"}`
	fixed := func(d map[string]interface{}) func(*testing.T) map[string]interface{} {
		return func(*testing.T) map[string]interface{} { return d }
	}
	scoped := make([]interface{}, 300)
	for i := range scoped {
		scoped[i] = map[string]interface{}{"type": "VerifiableCredential", "issuer": "did:example:i",
			"credentialSubject": map[string]interface{}{"id": "did:example:s"}}
	}
	var hits atomic.Int32
	cases := []struct {
		name   string
		doc    func(t *testing.T) map[string]interface{}
		limits JSONLDLimits
		want   bool
	}{
		{name: "a term no context defines", doc: fixed(doc(map[string]interface{}{"credentialSubject": map[string]interface{}{"alumniOf": "x"}})), want: true},
		{name: "a type no context defines", doc: fixed(doc(map[string]interface{}{"type": []interface{}{"VerifiableCredential", "AlumniCredential"}})), want: true},
		{name: "a relative id", doc: fixed(doc(map[string]interface{}{"id": "relative"})), want: true},
		{name: "a protected term redefined", doc: fixed(withContext(map[string]interface{}{"VerifiableCredential": "https://example.org/#VC"})), want: true},

		{name: "a context at a private address", doc: fixed(withContext("http://127.0.0.1:1/ctx.jsonld"))},
		{name: "a context that is no http URL", doc: fixed(withContext("ftp://example.org/ctx.jsonld"))},
		{name: "a context behind too many requests", doc: served(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Link", fmt.Sprintf(`</%d>; rel="alternate"; type="application/ld+json"`, hits.Add(1)))
		})},
		{name: "a context that names itself", doc: served(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, `{"@context":"http://%s/"}`, r.Host)
		})},
		{name: "a fetched context with too many terms", doc: served(func(w http.ResponseWriter, _ *http.Request) {
			var b strings.Builder
			b.WriteString(`{"@context":{"t0":"https://example.org/t0"`)
			for i := 1; i <= maxContextTerms; i++ {
				fmt.Fprintf(&b, `,"t%d":"https://example.org/t%d"`, i, i)
			}
			b.WriteString(`}}`)
			_, _ = fmt.Fprint(w, b.String())
		})},
		{name: "an inline context with too many terms", doc: fixed(withContext(inlineTerms(maxInlineContextTerms + 1)))},
		{name: "an inline term too long", doc: fixed(withContext(map[string]interface{}{"term": "https://example.org/" + strings.Repeat("a", maxContextTermBytes)}))},
		{name: "an answer that holds no context", doc: served(status(http.StatusOK, gatewayPage))},
		{name: "a type's context at a private address", doc: fixed(typeScoped("http://127.0.0.1:1/ctx.jsonld"))},
		{name: "a property's context at a private address", doc: fixed(propertyScoped("http://127.0.0.1:1/ctx.jsonld"))},
		{name: "a type's context answered 503", doc: servedIn(typeScoped, status(http.StatusServiceUnavailable, ""))},
		{name: "a property's context answered 503", doc: servedIn(propertyScoped, status(http.StatusServiceUnavailable, ""))},
		{name: "a type's context that holds none", doc: servedIn(typeScoped, status(http.StatusOK, gatewayPage))},
		{name: "a property's context that holds none", doc: servedIn(propertyScoped, status(http.StatusOK, gatewayPage))},
		{name: "a type's inline context with too many terms", doc: fixed(typeScoped(inlineTerms(maxInlineContextTerms + 1)))},
		{name: "a type's context JSON-LD refuses", doc: fixed(typeScoped(map[string]interface{}{"x": float64(5)})), want: true},
		{name: "the values limit", doc: fixed(doc(nil)), limits: JSONLDLimits{MaxValues: 2}},
		{name: "the scoped-context limit", doc: fixed(doc(map[string]interface{}{"evidence": scoped})), limits: JSONLDLimits{MaxScopedContextUses: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ExpandJSONLD(tc.doc(t), tc.limits)
			if err == nil {
				t.Fatal("expansion passed; the case needs a refusal")
			}
			if got := NotWellFormed(err); got != tc.want {
				t.Errorf("NotWellFormed = %v, want %v, for: %v", got, tc.want, err)
			}
		})
	}
	// The caller may have wrapped the error beside another.
	loading := ld.NewJsonLdError(ld.InvalidScopedContext, ld.NewJsonLdError(ld.LoadingRemoteContextFailed, nil))
	if NotWellFormed(errors.Join(errors.New("other"), loading)) {
		t.Error("a context that failed to load blames the document when joined with another error")
	}
	if NotWellFormed(nil) || NotWellFormed(fmt.Errorf("processor: pass at most one JSONLDLimits, got 2")) {
		t.Error("nil and a wrong call do not blame the document")
	}
}

// The refused value goes to logs: it is quoted clipped, whatever its size.
func TestExpandJSONLD_TheRefusedValueIsClipped(t *testing.T) {
	long := strings.Repeat("a", 200<<10)
	for name, doc := range map[string]map[string]interface{}{
		"type": {"@context": "https://www.w3.org/ns/credentials/v2", "type": []interface{}{"VerifiableCredential", long}},
		"id":   {"@context": "https://www.w3.org/ns/credentials/v2", "type": "VerifiableCredential", "id": long},
	} {
		_, err := ExpandJSONLD(doc, JSONLDLimits{})
		if !NotWellFormed(err) {
			t.Fatalf("%s: err = %v, want the document refused", name, err)
		}
		if n := len(err.Error()); n > 1024 {
			t.Errorf("%s: error text is %d bytes, want at most 1024", name, n)
		}
	}
}
