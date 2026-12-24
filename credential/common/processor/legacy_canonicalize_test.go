package processor

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

var legacyCanonicalizers = map[string]func(map[string]interface{}, ...JSONLDOptions) ([]byte, error){
	"LegacyCanonicalizeDocument": LegacyCanonicalizeDocument,
	"LegacyCanonicalize":         LegacyCanonicalize,
}

// piprate/json-gold asserts @protected is a boolean without checking.
func TestLegacyCanonicalize_RecoversFromPanic(t *testing.T) {
	doc := map[string]interface{}{"@context": map[string]interface{}{"@protected": "yes", "t": "https://example.org/t"}, "t": "x"}
	for name, canonicalize := range legacyCanonicalizers {
		t.Run(name, func(t *testing.T) {
			if _, err := canonicalize(doc); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestLegacyCanonicalize_LeavesTheDocumentAlone(t *testing.T) {
	for name, canonicalize := range legacyCanonicalizers {
		t.Run(name, func(t *testing.T) {
			doc := docWithContext(map[string]interface{}{"t": "https://example.org/t"}, "t")
			before := fmt.Sprint(doc)
			if _, err := canonicalize(doc); err != nil {
				t.Fatal(err)
			}
			if after := fmt.Sprint(doc); after != before {
				t.Fatalf("changed to %s", after)
			}
		})
	}
}

// v1.15.1 bundled these spellings, so it hashed a document naming one offline.
func TestLegacyCanonicalize_BundlesTheContextURLsV1_15_1Did(t *testing.T) {
	for context, term := range map[string]string{
		"https://www.w3.org/ns/credentials/v2":          "VerifiableCredential",
		"https://www.w3.org/ns/credentials/examples/v2": "ExampleAlumniCredential",
	} {
		for name, canonicalize := range legacyCanonicalizers {
			t.Run(name+" "+context, func(t *testing.T) {
				want, err := canonicalize(map[string]interface{}{"@context": context, "@type": term})
				if err != nil || len(want) == 0 {
					t.Fatalf("got %q, %v", want, err)
				}
				// A scoped-context limit must not make these spellings URLs to load.
				for _, limits := range []JSONLDOptions{{}, {JSONLDLimits: JSONLDLimits{MaxScopedContextUses: 1000}}} {
					got, err := canonicalize(map[string]interface{}{"@context": context + ".jsonld", "@type": term}, limits)
					if err != nil {
						t.Fatalf("limits %+v: %v", limits, err)
					}
					if string(got) != string(want) {
						t.Fatalf("limits %+v: got %s, want %s", limits, got, want)
					}
				}
			})
		}
	}
}

func TestLegacyCanonicalize_RefusesADocumentWithNoNQuads(t *testing.T) {
	if _, err := LegacyCanonicalize(map[string]interface{}{"@context": map[string]interface{}{}}); err == nil {
		t.Fatal("expected an error")
	}
}

// Linked blank nodes that differ by a literal need no search, so the clique
// that is refused when its nodes are interchangeable passes.
func TestLegacyCanonicalize_CountsLiteralsApart(t *testing.T) {
	clique := blankClique(4)
	for i, node := range clique["@graph"].([]interface{}) {
		node.(map[string]interface{})["name"] = fmt.Sprint(i)
	}
	for name, canonicalize := range legacyCanonicalizers {
		t.Run(name, func(t *testing.T) {
			if _, err := canonicalize(clique); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLegacyCanonicalize_RefusesNil(t *testing.T) {
	for name, canonicalize := range legacyCanonicalizers {
		if _, err := canonicalize(nil); err == nil {
			t.Fatalf("%s accepted nil", name)
		}
	}
}

// piprate/json-gold cannot count scoped contexts, so a credential verified on
// the lossy form under a limit the consumer set would otherwise cost seconds.
func TestLegacyCanonicalize_HoldsMaxScopedContextUses(t *testing.T) {
	limits := JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxScopedContextUses: 10}}
	for name, canonicalize := range legacyCanonicalizers {
		t.Run(name, func(t *testing.T) {
			if _, err := canonicalize(scopedDoc(8, "p"), limits); err != nil {
				t.Fatalf("under the limit: %v", err)
			}
			if _, err := canonicalize(scopedDoc(30, "p"), limits); !errors.Is(err, ErrTooManyScopedContextUses) {
				t.Fatalf("over the limit: err = %v, want ErrTooManyScopedContextUses", err)
			}
			if _, err := canonicalize(scopedDoc(30, "p")); err != nil {
				t.Fatalf("no limit: %v", err)
			}
		})
	}
}

// The scoped-context count must not load a context the legacy run then loads
// again.
func TestLegacyCanonicalize_LoadsAFailingContextOnce(t *testing.T) {
	requests := 0
	o := serve(func(string) string { requests++; return "" })
	o.MaxScopedContextUses = 1000
	for name, canonicalize := range legacyCanonicalizers {
		t.Run(name, func(t *testing.T) {
			requests = 0
			_, err := canonicalize(docUsing(loaderHost+"ctx", "term"), o)
			if !errors.Is(err, ErrContextLoad) {
				t.Fatalf("err = %v, want ErrContextLoad", err)
			}
			if requests != 1 {
				t.Fatalf("requests = %d, want 1", requests)
			}
		})
	}
}

// piprate/json-gold has no limit of its own on the remote contexts of one
// @context value; a scoped-context limit must not add pilacorp/json-gold's.
func TestLegacyCanonicalize_ScopedLimitAddsNoRemoteContextLimit(t *testing.T) {
	o := serve(func(url string) string { return termContext("t" + strings.TrimPrefix(url, loaderHost+"c")) })
	contexts := []interface{}{}
	doc := map[string]interface{}{"@id": "https://example.org/subject"}
	for i := range 40 {
		contexts = append(contexts, fmt.Sprintf("%sc%d", loaderHost, i))
		doc[fmt.Sprintf("t%d", i)] = "v"
	}
	doc["@context"] = contexts
	for name, canonicalize := range legacyCanonicalizers {
		t.Run(name, func(t *testing.T) {
			want, err := canonicalize(doc, o)
			if err != nil {
				t.Fatal(err)
			}
			limited := o
			limited.MaxScopedContextUses = 1000
			got, err := canonicalize(doc, limited)
			if err != nil || string(got) != string(want) {
				t.Fatalf("with a scoped limit: %v", err)
			}
		})
	}
}

// piprate/json-gold takes time that grows with the square of the values one
// property holds (20,000 take seconds), so the old forms refuse a document of
// more than 10,000 values whatever limits the caller passes. The standard form
// is not held to it.
func TestLegacyCanonicalize_RefusesMoreThanTenThousandValues(t *testing.T) {
	doc := func(names int) map[string]interface{} {
		v := make([]interface{}, names)
		for i := range v {
			v[i] = fmt.Sprintf("v%d", i)
		}
		// 7 values besides the names: @context and its one element, type and
		// its one element, issuer, credentialSubject and its id; name is the 8th.
		return map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":              []interface{}{"VerifiableCredential"},
			"issuer":            "did:example:i",
			"credentialSubject": map[string]interface{}{"id": "did:example:s", "name": v},
		}
	}
	for name, canonicalize := range legacyCanonicalizers {
		t.Run(name, func(t *testing.T) {
			if _, err := canonicalize(doc(10000 - 8)); err != nil {
				t.Errorf("10,000 values: %v", err)
			}
			for _, limits := range [][]JSONLDOptions{nil, {{JSONLDLimits: JSONLDLimits{MaxValues: 50000}}}} {
				_, err := canonicalize(doc(10000-8+1), limits...)
				if !errors.Is(err, ErrLegacyTooManyValues) || errors.Is(err, ErrTooManyValues) {
					t.Errorf("10,001 values, limits %v: got %v, want ErrLegacyTooManyValues alone", limits, err)
				}
			}
		})
	}
	if _, err := CanonicalizeNQuads(doc(10000)); err != nil {
		t.Errorf("standard form, 10,008 values: %v", err)
	}
}
