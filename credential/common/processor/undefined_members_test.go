package processor

import (
	"errors"
	"fmt"
	"reflect"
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
