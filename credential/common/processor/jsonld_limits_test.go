package processor

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"testing"
)

func TestCheckJSONLDLimits_MaxValues(t *testing.T) {
	// 3 members, one of them an array of 2: 5 values.
	doc := map[string]interface{}{"@context": "https://www.w3.org/ns/credentials/v2", "a": "x", "b": []interface{}{"y", "z"}}
	if err := CheckJSONLDLimits(doc, JSONLDLimits{MaxValues: 5}); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if err := CheckJSONLDLimits(doc, JSONLDLimits{MaxValues: 4}); !errors.Is(err, ErrTooManyValues) {
		t.Fatalf("over the limit: err = %v, want ErrTooManyValues", err)
	}
}

// scopedDoc uses the property-scoped term p on n objects. json-gold applies
// the document's context once, p's once for the key and once per object.
func scopedDoc(n int, key string) map[string]interface{} {
	items := make([]interface{}, n)
	for i := range items {
		items[i] = map[string]interface{}{"q": "v"}
	}
	return map[string]interface{}{
		"@context": map[string]interface{}{
			"@vocab": "https://ex.org/",
			"p":      map[string]interface{}{"@id": "https://ex.org/p", "@context": map[string]interface{}{"q": "https://ex.org/q"}},
		},
		key: items,
	}
}

// The limit counts every application of a scoped context, not every key: one
// key over many objects is refused.
func TestMaxScopedContextUses_ObjectsUnderOneKey(t *testing.T) {
	limits := JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxScopedContextUses: 10}}
	if _, err := CanonicalizeNQuads(scopedDoc(8, "p"), limits); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if _, err := CanonicalizeNQuads(scopedDoc(9, "p"), limits); !errors.Is(err, ErrTooManyScopedContextUses) {
		t.Fatalf("over the limit: err = %v, want ErrTooManyScopedContextUses", err)
	}
	if _, err := CanonicalizeNQuads(scopedDoc(10, "p")); err != nil {
		t.Fatalf("no limit: %v", err)
	}
}

// Compaction selects the scoped term for a key written as its IRI, and
// applies its context too.
func TestMaxScopedContextUses_CompactionOfFullIRIKey(t *testing.T) {
	doc := scopedDoc(20, "https://ex.org/p")
	doc["@context"] = []interface{}{"https://www.w3.org/ns/credentials/v2", doc["@context"]}
	_, _, err := CompactedForms(doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxScopedContextUses: 10}})
	if !errors.Is(err, ErrTooManyScopedContextUses) {
		t.Fatalf("err = %v, want ErrTooManyScopedContextUses", err)
	}
}

// Every entry point that takes the limits enforces MaxValues on its input,
// and refuses a second limits value rather than dropping it.
func TestEntryPointLimits(t *testing.T) {
	doc := scopedDoc(10, "p")
	if _, err := CanonicalizeNQuads(doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: 5}}); !errors.Is(err, ErrTooManyValues) {
		t.Fatalf("MaxValues: err = %v, want ErrTooManyValues", err)
	}
	if _, err := ExpandJSONLD(doc, JSONLDOptions{}, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: 5}}); err == nil {
		t.Fatal("two limits values were accepted")
	}
}

// limitEntries are the entry points that count MaxValues on their input.
var limitEntries = map[string]func(map[string]interface{}, JSONLDOptions) error{
	"CheckJSONLDLimits": func(d map[string]interface{}, o JSONLDOptions) error { return CheckJSONLDLimits(d, o.JSONLDLimits) },
	"CanonicalizeDocument": func(d map[string]interface{}, l JSONLDOptions) error {
		_, err := CanonicalizeDocument(d, l)
		return err
	},
	"Canonicalize": func(d map[string]interface{}, l JSONLDOptions) error {
		_, err := Canonicalize(d, l)
		return err
	},
	"LegacyCanonicalizeDocument": func(d map[string]interface{}, l JSONLDOptions) error {
		_, err := LegacyCanonicalizeDocument(d, l)
		return err
	},
	"LegacyCanonicalize": func(d map[string]interface{}, l JSONLDOptions) error {
		_, err := LegacyCanonicalize(d, l)
		return err
	},
	"ExpandJSONLD": func(d map[string]interface{}, l JSONLDOptions) error {
		_, err := ExpandJSONLD(d, l)
		return err
	},
	"CompactedForms": func(d map[string]interface{}, l JSONLDOptions) error {
		_, _, err := CompactedForms(d, l)
		return err
	},
}

// Values inside a Go type encoding/json marshals count as the JSON json-gold
// reads them as.
func TestCheckJSONLDLimits_MaxValuesGoTyped(t *testing.T) {
	// 2 members, one of them an array of 3: 5 values. The types are terms of
	// the v2 context, so the entries that expand in safe mode accept the shape.
	newDoc := func() map[string]interface{} {
		return map[string]interface{}{
			"@context": "https://www.w3.org/ns/credentials/v2",
			"type":     []string{"VerifiableCredential", "VerifiablePresentation", "EnvelopedVerifiableCredential"},
		}
	}
	for name, entry := range limitEntries {
		t.Run(name, func(t *testing.T) {
			if err := entry(newDoc(), JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: 5}}); err != nil {
				t.Fatalf("at the limit: %v", err)
			}
			if err := entry(newDoc(), JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: 4}}); !errors.Is(err, ErrTooManyValues) {
				t.Fatalf("over the limit: err = %v, want ErrTooManyValues", err)
			}
		})
	}
}

// The legacy path counts the values the document holds, as CheckJSONLDLimits
// does, not the value objects it makes of numbers and booleans before
// json-gold reads them.
func TestCanonicalizeDocument_MaxValuesCountsTheDocument(t *testing.T) {
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(`{"@context":"https://www.w3.org/ns/credentials/v2","n":[1,2,3,4,5,6,7,8,9,10],"b":true}`), &decoded); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		doc    map[string]interface{}
		values int
	}{
		// @context, n and its 10 numbers, b.
		{"decoded numbers", decoded, 13},
		// @context, n and its 100 numbers.
		{"Go-typed numbers", map[string]interface{}{"@context": "https://www.w3.org/ns/credentials/v2", "n": make([]int, 100)}, 102},
		// The legacy path writes NaN as a string; the count reads no number.
		{"NaN", map[string]interface{}{"@context": "https://www.w3.org/ns/credentials/v2", "n": math.NaN()}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, err := CanonicalizeDocument(tc.doc)
			if err != nil {
				t.Fatalf("no limits: %v", err)
			}
			got, err := CanonicalizeDocument(tc.doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: tc.values}})
			if err != nil {
				t.Fatalf("at the limit: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("limits changed the output")
			}
			if _, err := CanonicalizeDocument(tc.doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: tc.values - 1}}); !errors.Is(err, ErrTooManyValues) {
				t.Fatalf("over the limit: err = %v, want ErrTooManyValues", err)
			}
			if err := CheckJSONLDLimits(tc.doc, JSONLDLimits{MaxValues: tc.values}); err != nil {
				t.Fatalf("CheckJSONLDLimits at the limit: %v", err)
			}
		})
	}
}

// MaxValues is counted before the document is converted or copied, and the
// count stops at the limit, so a document that contains itself is refused by
// the limit on every entry instead of walked.
func TestMaxValues_CountedBeforeConversion(t *testing.T) {
	for name, entry := range limitEntries {
		t.Run(name, func(t *testing.T) {
			doc := map[string]interface{}{"@context": "https://www.w3.org/ns/credentials/v2", "type": "VerifiableCredential"}
			doc["self"] = doc
			if err := entry(doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: 10}}); !errors.Is(err, ErrTooManyValues) {
				t.Fatalf("err = %v, want ErrTooManyValues", err)
			}
		})
	}
}
