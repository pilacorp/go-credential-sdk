package ldproc

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pilacorp/json-gold/ld"
	legacyld "github.com/piprate/json-gold/ld"
)

// NotWellFormed tells a document that is not well-formed JSON-LD from a
// failure that says nothing about it. The first group is what VC Data Model
// 2.0 §5.2 and JSON-LD safe mode refuse; the second is every load failure and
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
	const gatewayPage = `{"error":"rate limited"}`
	const url = loaderHost + "ctx"
	answers := func(body string) JSONLDOptions { return serve(func(string) string { return body }) }
	scoped := make([]interface{}, 300)
	for i := range scoped {
		scoped[i] = map[string]interface{}{"type": "VerifiableCredential", "issuer": "did:example:i",
			"credentialSubject": map[string]interface{}{"id": "did:example:s"}}
	}
	cases := []struct {
		name   string
		doc    map[string]interface{}
		limits JSONLDOptions
		want   bool
	}{
		{name: "a term no context defines", doc: doc(map[string]interface{}{"credentialSubject": map[string]interface{}{"alumniOf": "x"}}), want: true},
		{name: "a type no context defines", doc: doc(map[string]interface{}{"type": []interface{}{"VerifiableCredential", "AlumniCredential"}}), want: true},
		{name: "a relative id", doc: doc(map[string]interface{}{"id": "relative"}), want: true},
		{name: "a protected term redefined", doc: withContext(map[string]interface{}{"VerifiableCredential": "https://example.org/#VC"}), want: true},

		{name: "a context no loader is given for", doc: withContext(url)},
		{name: "a context that is no http URL", doc: withContext("ftp://example.org/ctx.jsonld")},
		{name: "a context that names itself", doc: withContext(url), limits: answers(`{"@context":"` + url + `"}`)},
		{name: "a loaded context with too many terms", doc: withContext(url), limits: serve(func(string) string {
			var b strings.Builder
			b.WriteString(`{"@context":{"t0":"https://example.org/t0"`)
			for i := 1; i <= maxContextTerms; i++ {
				fmt.Fprintf(&b, `,"t%d":"https://example.org/t%d"`, i, i)
			}
			b.WriteString(`}}`)
			return b.String()
		})},
		{name: "an inline context with too many terms", doc: withContext(inlineTerms(maxInlineContextTerms + 1))},
		{name: "an inline term too long", doc: withContext(map[string]interface{}{"term": "https://example.org/" + strings.Repeat("a", maxContextTermBytes)})},
		{name: "an answer that holds no context", doc: withContext(url), limits: answers(gatewayPage)},
		{name: "a type's context no loader is given for", doc: typeScoped(url)},
		{name: "a property's context no loader is given for", doc: propertyScoped(url)},
		{name: "a type's context the loader fails on", doc: typeScoped(url), limits: answers("")},
		{name: "a property's context the loader fails on", doc: propertyScoped(url), limits: answers("")},
		{name: "a type's context that holds none", doc: typeScoped(url), limits: answers(gatewayPage)},
		{name: "a property's context that holds none", doc: propertyScoped(url), limits: answers(gatewayPage)},
		{name: "a type's inline context with too many terms", doc: typeScoped(inlineTerms(maxInlineContextTerms + 1))},
		{name: "a type's context JSON-LD refuses", doc: typeScoped(map[string]interface{}{"x": float64(5)}), want: true},
		{name: "the values limit", doc: doc(nil), limits: JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: 2}}},
		{name: "the scoped-context limit", doc: doc(map[string]interface{}{"evidence": scoped}), limits: JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxScopedContextUses: 1}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ExpandJSONLD(tc.doc, tc.limits)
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
	// The same for this package's own errors, which are piprate's type.
	refused := ld.NewJsonLdError(ld.InvalidTermDefinition, "t")
	for _, own := range []error{ErrContextLoad, ErrContextOverflow, ErrNoContextLoader} {
		if NotWellFormed(errors.Join(refused, &contextError{"https://example.org/c", own})) {
			t.Errorf("%v blames the document when joined with another error", own)
		}
	}
	if NotWellFormed(nil) || NotWellFormed(fmt.Errorf("processor: pass at most one JSONLDOptions, got 2")) {
		t.Error("nil and a wrong call do not blame the document")
	}
}

// The refused value goes to logs: it is quoted clipped, whatever its size.
func TestExpandJSONLD_TheRefusedValueIsClipped(t *testing.T) {
	long := strings.Repeat("a", 200<<10)
	for name, doc := range map[string]map[string]interface{}{
		"type": {"@context": "https://www.w3.org/ns/credentials/v2", "type": []interface{}{"VerifiableCredential", long}},
		"id":   {"@context": "https://www.w3.org/ns/credentials/v2", "type": "VerifiableCredential", "id": long},
		// json-gold writes these into its errors itself.
		"an IRI of its context":            {"@context": map[string]interface{}{"t": "a\nlevel=error \x1b[31m"}},
		"a term definition of its context": {"@context": map[string]interface{}{"t": []interface{}{long + "\n"}}},
		"a key of a definition":            {"@context": map[string]interface{}{"t": map[string]interface{}{"@id": "https://example.org/t", "\n" + long: 1}}},
		"a definition in a scoped context": {"@context": map[string]interface{}{"T": map[string]interface{}{"@id": "https://example.org/T", "@context": map[string]interface{}{"t": []interface{}{"\n" + long}}}}, "@type": "T"},
	} {
		_, err := ExpandJSONLD(doc, JSONLDOptions{})
		if !NotWellFormed(err) {
			t.Fatalf("%s: err = %v, want the document refused", name, err)
		}
		if n := len(err.Error()); n > 1024 {
			t.Errorf("%s: error text is %d bytes, want at most 1024", name, n)
		}
		if strings.ContainsAny(err.Error(), "\n\x1b") {
			t.Errorf("%s: a control character reaches the error: %.200q", name, err)
		}
	}
}

// The library that reads the old forms quotes the document in its errors too.
func TestLegacyCanonicalizeDocument_TheRefusedValueIsClipped(t *testing.T) {
	_, err := LegacyCanonicalizeDocument(map[string]interface{}{"@context": map[string]interface{}{"@version": "\n" + strings.Repeat("a", 200<<10)}, "@id": "urn:x"})
	if err == nil {
		t.Fatal("an invalid @version was read")
	}
	if text := err.Error(); len(text) > 1024 || strings.Contains(text, "\n") {
		t.Errorf("error text of %d bytes: %.200q", len(text), text)
	}
}

// So do the Details of its errors. The error errors.As finds for an old form has
// the code of that library, piprate v0.7.0, and bounded Details.
func TestLegacyCanonicalize_DetailsAreBounded(t *testing.T) {
	type m = map[string]interface{}
	for name, v := range map[string]string{
		"long":        strings.Repeat("a", 200<<10),
		"line breaks": strings.Repeat("\n", 20_000),
		"short":       "a",
	} {
		for where, tc := range map[string]struct {
			ctx      m
			code     legacyld.ErrorCode
			isString bool
		}{
			"version":         {m{"@version": v}, legacyld.InvalidVersionValue, true},
			"term definition": {m{"t": []interface{}{v}}, legacyld.InvalidTermDefinition, false},
		} {
			for form, canonicalize := range legacyCanonicalizers {
				_, err := canonicalize(m{"@context": tc.ctx, "@id": "urn:x"})
				var found *legacyld.JsonLdError
				if !errors.As(err, &found) || found.Code != tc.code || !errors.Is(err, found) {
					t.Errorf("%s, %s, %s: err = %.200v, found %.200v, want code %q", form, name, where, err, found, tc.code)
					continue
				}
				if text := fmt.Sprint(found.Details); len(text) > 1024 || strings.Contains(text, "\n") {
					t.Errorf("%s, %s, %s: Details of %d bytes: %.200q", form, name, where, len(text), text)
				}
				if _, isString := found.Details.(string); isString != tc.isString {
					t.Errorf("%s, %s, %s: Details is a %T", form, name, where, found.Details)
				}
				if list, isList := found.Details.([]interface{}); name == "short" && !tc.isString && (!isList || len(list) != 1 || list[0] != "a") {
					t.Errorf("%s: Details = %#v, want the value the library gave", form, found.Details)
				}
			}
		}
	}
}
