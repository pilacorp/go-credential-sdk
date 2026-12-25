package ldproc

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// A member is undefined when expansion leaves it out: judged under the
// document's contexts and the contexts its types bring.
func TestUndefinedMembers(t *testing.T) {
	const v2 = "https://www.w3.org/ns/credentials/v2"
	for name, tc := range map[string]struct {
		doc  map[string]interface{}
		want []string
	}{
		"v2 terms, some of the type's own context": {map[string]interface{}{
			"@context": []interface{}{v2}, "id": "urn:a", "type": []interface{}{"VerifiableCredential"}, "issuer": "did:example:i",
			"validFrom": "2026-01-01T00:00:00Z", "name": "n", "azp": "a", "client_id": "c", "status": map[string]interface{}{"x": "y"},
		}, []string{"azp", "client_id", "status"}},
		"defined by an inline context": {map[string]interface{}{
			"@context": []interface{}{v2, map[string]interface{}{"azp": "https://example.org/azp"}}, "type": "VerifiableCredential", "azp": "a", "scope": "s",
		}, []string{"scope"}},
		"defined by the context of an inline type": {map[string]interface{}{
			"@context": []interface{}{v2, map[string]interface{}{"T": map[string]interface{}{
				"@id": "https://example.org/T", "@context": map[string]interface{}{"scope": "https://example.org/scope"}}}},
			"type": []interface{}{"VerifiableCredential", "T"}, "azp": "a", "scope": "s",
		}, []string{"azp"}},
		"undefined-terms/v2 defines them all": {map[string]interface{}{
			"@context": []interface{}{v2, "https://www.w3.org/ns/credentials/undefined-terms/v2"}, "type": "VerifiableCredential", "azp": "a",
		}, nil},
		// Expansion keeps an IRI, but no context gave it a meaning.
		"an IRI no context maps": {map[string]interface{}{
			"@context": []interface{}{v2}, "type": "VerifiableCredential", "https://example.org/azp": "a", "urn:example:role": map[string]interface{}{"a": "b"},
		}, []string{"https://example.org/azp", "urn:example:role"}},
		"under a prefix of a context": {map[string]interface{}{
			"@context": []interface{}{v2, map[string]interface{}{"ex": "https://example.org/", "https://example.org/b": map[string]interface{}{"@id": "https://example.org/b", "@type": "@json"}}},
			"type":     "VerifiableCredential", "ex:a": "a", "https://example.org/b": "b", "no:a": "a",
		}, []string{"no:a"}},
	} {
		got, err := UndefinedMembers(tc.doc)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %v, %v, want %v", name, got, err, tc.want)
		}
	}
	inline := map[string]interface{}{"@context": map[string]interface{}{"a": map[string]interface{}{"@id": "https://example.org/a", "@context": map[string]interface{}{"b": "https://example.org/b"}}}, "a": "b"}
	terms := make(map[string]interface{}, maxInlineContextTerms+1)
	for i := 0; i <= maxInlineContextTerms; i++ {
		terms[fmt.Sprintf("t%d", i)] = "https://example.org/t"
	}
	if _, err := UndefinedMembers(map[string]interface{}{"@context": terms}); !errors.Is(err, ErrTooManyContextTerms) {
		t.Errorf("err = %v, want ErrTooManyContextTerms", err)
	}
	if _, err := UndefinedMembers(inline, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: 1}}); !errors.Is(err, ErrTooManyValues) {
		t.Errorf("err = %v, want ErrTooManyValues", err)
	}
	if _, err := UndefinedMembers(map[string]interface{}{"@context": "http://127.0.0.1:1/ctx.jsonld", "a": "b"}); err == nil || NotWellFormed(err) {
		t.Errorf("a context that cannot be loaded: err = %v, want an error that does not blame the document", err)
	}
}

// The context of a type is applied once per mention, so a type named over and
// over costs what the caller's limit on those uses is there to stop.
func TestUndefinedMembers_CountsTheContextsOfTheTypes(t *testing.T) {
	doc := map[string]interface{}{
		"@context": map[string]interface{}{"type": "@type", "T": map[string]interface{}{"@id": "https://example.org/T", "@context": map[string]interface{}{"a": "https://example.org/a"}}},
		"type":     []interface{}{"T", "T", "T"}, "a": "b", "azp": "c",
	}
	if got, err := UndefinedMembers(doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxScopedContextUses: 3}}); err != nil || !reflect.DeepEqual(got, []string{"azp"}) {
		t.Errorf("at the limit: got %v, %v, want [azp]", got, err)
	}
	if _, err := UndefinedMembers(doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxScopedContextUses: 2}}); !errors.Is(err, ErrTooManyScopedContextUses) || NotWellFormed(err) {
		t.Errorf("over the limit: err = %v, want ErrTooManyScopedContextUses and no blame on the document", err)
	}
}

// A type's context is read relative to the document that defines the type, in
// every place a context URL may stand in it, and that document's own data is
// left as the loader gave it: a second call reads the same.
func TestUndefinedMembers_RelativeScopedContext(t *testing.T) {
	const dir = "https://contexts.invalid/scoped/"
	for name, scoped := range map[string]string{
		"absolute":                               `"` + dir + `inner"`,
		"relative":                               `"inner"`,
		"from the root":                          `"/scoped/inner"`,
		"in an array":                            `[{"other":"https://example.org/terms#other"},"inner"]`,
		"imported":                               `{"@version":1.1,"@import":"inner"}`,
		"imported, with a term that has its own": `{"@version":1.1,"@import":"nested"}`,
		"in a term, beside the member's own": `{"note":"https://example.org/terms#note",
			"badge":{"@id":"https://example.org/terms#badge","@context":"inner"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			options := JSONLDOptions{ContextLoader: func(_ context.Context, url string) ([]byte, error) {
				switch url {
				case dir + "main":
					return []byte(`{"@context":{"@version":1.1,"Noted":{"@id":"https://example.org/terms#Noted","@context":` + scoped + `}}}`), nil
				case dir + "inner":
					return []byte(`{"@context":{"note":"https://example.org/terms#note"}}`), nil
				case dir + "nested":
					return []byte(`{"@context":{"note":"https://example.org/terms#note",
						"badge":{"@id":"https://example.org/terms#badge","@context":"inner"}}}`), nil
				}
				return nil, fmt.Errorf("asked for %s", url)
			}}
			doc := map[string]interface{}{
				"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", dir + "main"},
				"type":     []interface{}{"VerifiableCredential", "Noted"},
				"note":     "defined by the type's context",
				"stray":    "defined by none",
			}
			for call := 1; call <= 2; call++ {
				got, err := UndefinedMembers(doc, options)
				if err != nil || !slices.Equal(got, []string{"stray"}) {
					t.Fatalf("call %d: UndefinedMembers = %v, %v; want [stray]", call, got, err)
				}
			}
		})
	}
}

// A relative @vocab in a type's context resolves against the document's base,
// not the context's URL. A member it does not make absolute is one expansion
// drops, and both must say so.
func TestUndefinedMembers_RelativeVocabInAScopedContext(t *testing.T) {
	const main = "https://contexts.invalid/scoped/main"
	for scoped, want := range map[string][]string{
		`{"@vocab":"sub/"}`: {"note"},
		`{"@vocab":""}`:     {"note"},
		`[{"@base":"https://base.invalid/"},{"@vocab":"sub/"}]`: nil,
		`[{"@vocab":"sub/"},{"@base":"https://base.invalid/"}]`: {"note"},
	} {
		options := JSONLDOptions{ContextLoader: func(_ context.Context, url string) ([]byte, error) {
			if url != main {
				return nil, fmt.Errorf("asked for %s", url)
			}
			return []byte(`{"@context":{"@version":1.1,"Noted":{"@id":"https://example.org/terms#Noted","@context":` + scoped + `}}}`), nil
		}}
		doc := map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", main},
			"type":     []interface{}{"VerifiableCredential", "Noted"},
			"note":     "x",
		}
		if _, err := ExpandJSONLD(doc, options); (err == nil) != (want == nil) {
			t.Errorf("%s: expansion = %v", scoped, err)
		}
		if got, err := UndefinedMembers(doc, options); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: UndefinedMembers = %v, %v; want %v", scoped, got, err, want)
		}
	}
}

// Each entry of a scoped context copies all the terms active so far, so the
// entries are on the budget of the contexts an operation loads. Here two are
// taken before "Noted": the context that is loaded, and the entry the 2.0
// context gives VerifiableCredential.
func TestUndefinedMembers_BoundsTheEntriesOfScopedContexts(t *testing.T) {
	const loaded = "https://contexts.invalid/noted"
	for _, tc := range []struct {
		entries, uses int
		refused       bool
	}{
		{1022, 1, false},
		{1023, 1, true},
		{511, 2, false},
		{512, 2, true},
	} {
		entries := strings.TrimSuffix(strings.Repeat("{},", tc.entries), ",")
		options := JSONLDOptions{ContextLoader: func(context.Context, string) ([]byte, error) {
			return []byte(`{"@context":{"@version":1.1,"Noted":{"@id":"https://example.org/terms#Noted","@context":[` + entries + `]}}}`), nil
		}}
		types := []interface{}{"VerifiableCredential"}
		for range tc.uses {
			types = append(types, "Noted")
		}
		_, err := UndefinedMembers(map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", loaded},
			"type":     types,
		}, options)
		if !tc.refused {
			if err != nil {
				t.Errorf("%d entries, %d uses: %v", tc.entries, tc.uses, err)
			}
			continue
		}
		if !errors.Is(err, ErrContextOverflow) {
			t.Errorf("%d entries, %d uses: err = %v, want ErrContextOverflow", tc.entries, tc.uses, err)
		} else if strings.Contains(err.Error(), scopedContextURL) {
			t.Errorf("%q names a context no document has", err)
		}
	}
}
