package processor

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
)

var legacyCanonicalizers = map[string]func(map[string]interface{}, ...JSONLDLimits) ([]byte, error){
	"LegacyCanonicalizeDocument": LegacyCanonicalizeDocument,
	"LegacyCanonicalize":         LegacyCanonicalize,
}

// piprate/json-gold does not stop at a context that names itself, and the stack
// overflow that follows ends the process past any recover.
func TestLegacyCanonicalize_StopsAtAContextIncludingItself(t *testing.T) {
	srv := contextServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"@context":"http://%s/"}`, r.Host)
	})
	useTestClient(t, srv)
	for name, canonicalize := range legacyCanonicalizers {
		t.Run(name, func(t *testing.T) {
			if _, err := canonicalize(docUsing(srv.URL+"/", "term")); !errors.Is(err, ErrContextOverflow) {
				t.Fatalf("got %v", err)
			}
		})
	}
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
	useTestClient(t, contextServer(t, func(http.ResponseWriter, *http.Request) {}))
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
				got, err := canonicalize(map[string]interface{}{"@context": context + ".jsonld", "@type": term})
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != string(want) {
					t.Fatalf("got %s, want %s", got, want)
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
