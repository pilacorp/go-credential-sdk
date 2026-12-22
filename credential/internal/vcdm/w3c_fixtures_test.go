package vcdm_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// notADocumentRule lists the W3C inputs whose verdict is not about the
// document these checks read.
var notADocumentRule = map[string]string{
	// The proof has no type: VC Data Integrity §2.1, the proof step's.
	"credential-proof-missing-type-fail": "proof",
	// A carried credential secured only by the presentation: the names carry
	// no verdict, and what a presentation carries is the caller's to check.
	"presentation-self-asserted-vc-holder-mismatch": "carried credential",
	"presentation-self-asserted-vc-issuer-mismatch": "carried credential",
	"presentation-self-asserted-vc-no-holder":       "carried credential",
	// The carried credential lacks its type; the presentation itself conforms.
	"presentation-vc-missing-required-type-fail": "carried credential",
}

// TestW3CFixtures holds the two halves of the conformance check, the rules
// by name and safe-mode JSON-LD expansion, to the verdict W3C gave each input
// of its VC Data Model 2.0 test suite.
func TestW3CFixtures(t *testing.T) {
	root := filepath.Join("testdata", "w3c-vcdm2", "input")
	var files []string
	for _, pattern := range []string{"*.json", filepath.Join("names-and-descriptions", "*.json")} {
		found, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, found...)
	}
	if len(files) != 120 {
		t.Fatalf("found %d inputs, want the 120 of the suite", len(files))
	}

	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".json")
		if _, skip := notADocumentRule[name]; skip {
			continue
		}
		wantRefused := strings.HasSuffix(name, "-fail") || strings.HasSuffix(name, "-fail-or-inject")
		if !wantRefused && !strings.HasSuffix(name, "-ok") {
			t.Errorf("%s: the name carries no verdict; add it to notADocumentRule or handle it", name)
			continue
		}
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			// The suite fills these in when it runs.
			raw = []byte(strings.NewReplacer(
				`"PAST DATE"`, `"2020-01-01T00:00:00Z"`,
				`"FUTURE DATE"`, `"2099-01-01T00:00:00Z"`).Replace(string(raw)))
			var doc map[string]interface{}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}

			check := vcdm.CheckPresentation
			if !strings.HasPrefix(name, "presentation-") {
				check = vcdm.CheckCredential
				injectIssuer(doc)
			}
			for _, sign := range []bool{true, false} {
				byName := check(doc, vcdm.Options{Sign: sign})
				if byName != nil && !errors.Is(byName, vcdm.ErrNonConformingDocument) {
					t.Errorf("sign=%v: error does not wrap ErrNonConformingDocument: %v", sign, byName)
				}
				_, expand := processor.ExpandJSONLD(withoutProof(doc))
				refused := byName != nil || expand != nil
				if refused != wantRefused {
					t.Errorf("sign=%v: refused=%v, want %v (by name: %v; expansion: %v)", sign, refused, wantRefused, byName, expand)
				}
			}
		})
	}
}

// injectIssuer does what the suite's createRequestBody (tests/mock.data.js)
// does to an input before it is issued: the inputs leave the issuer for the
// implementation under test to fill in, unless they state one, or state null.
func injectIssuer(credential map[string]interface{}) {
	const id = "did:example:issuer"
	issuer, present := credential["issuer"]
	if obj, ok := issuer.(map[string]interface{}); ok {
		if v, has := obj["id"]; has && v == nil {
			return
		}
		if s, _ := obj["id"].(string); s == "" {
			obj["id"] = id
		}
		return
	}
	if present && issuer == nil {
		return
	}
	if s, _ := issuer.(string); s == "" {
		credential["issuer"] = id
	}
}

// withoutProof drops the proof, which no route expands with the document: a
// Data Integrity proof is canonicalized on its own, and a JOSE or COSE
// payload carries none.
func withoutProof(doc map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(doc))
	for k, v := range doc {
		if k != "proof" {
			out[k] = v
		}
	}
	return out
}
