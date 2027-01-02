package verificationmethod

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/vmurl"
)

// A document can repeat one short reference thousands of times beside a long id of its own. The id
// is taken apart once for the whole list and no reference is joined to it. Both allocate, so the
// allocations each further reference adds show it without a clock: none. Nor does a method that the
// purpose does not list add one.
func TestSelectLatestActiveVMForPurpose_ReadsTheDocumentIDOnce(t *testing.T) {
	did := "did:example:" + strings.Repeat("a", 100)
	key := VerificationMethodEntry{ID: "#k", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did,
		PublicKeyHex: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"} // the generator of secp256k1, SEC 2 §2.4.1
	const more = 1000
	for name, document := range map[string]func(references int) *DIDDocument{
		"listed": func(n int) *DIDDocument {
			return &DIDDocument{ID: did, VerificationMethod: []VerificationMethodEntry{key, {ID: "#other"}}, AssertionMethod: slices.Repeat([]string{"#k"}, n)}
		},
		"beside unlisted methods": func(n int) *DIDDocument {
			return &DIDDocument{ID: did, VerificationMethod: append(slices.Repeat([]VerificationMethodEntry{{ID: "#other"}}, n), key), AssertionMethod: []string{"#k"}}
		},
		"embedded": func(n int) *DIDDocument {
			var doc DIDDocument
			if err := json.Unmarshal([]byte(`{"id":"`+did+`","assertionMethod":[`+strings.Repeat(`"#k",`, n)+
				`{"id":"#k","type":"`+key.Type+`","controller":"`+did+`","publicKeyHex":"`+key.PublicKeyHex+`"}]}`), &doc); err != nil {
				t.Fatal(err)
			}
			return &doc
		},
	} {
		t.Run(name, func(t *testing.T) {
			count := func(references int) float64 {
				doc := document(references)
				return testing.AllocsPerRun(3, func() {
					if vm, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod"); err != nil || vm.ID != did+"#k" {
						t.Fatalf("got %v, %v", vm, err)
					}
				})
			}
			if got := (count(1+more) - count(1)) / more; got > 0.5 {
				t.Errorf("each further entry adds %.1f allocations, want 0", got)
			}
		})
	}
}

// A verifier asks one document for the key of every signature. The ids are made absolute when it is read, and making
// one of these absolute allocates, so what each further entry adds to a question shows whether it is done again. A
// document that says all in its fields can be edited after it was decoded, and is answered from as it is now.
func TestVerifierQuestions_MakeNoIDAbsoluteAgain(t *testing.T) {
	const more = 200
	method := func(id string) string {
		return `{"id":"` + id + `","type":"EcdsaSecp256k1VerificationKey2019","controller":"did:example:s","publicKeyHex":"` + secp256k1Generator + `"`
	}
	text := func(entries int) string {
		var refs, methods strings.Builder
		for i := range entries {
			refs.WriteString(`"./r` + strconv.Itoa(i) + `",`)
			methods.WriteString(method("./m"+strconv.Itoa(i)) + `,"revoked":"2020-01-01T00:00:00Z"},`)
		}
		return `{"id":"did:example:s","verificationMethod":[` + methods.String() + method("./k") + `}],"assertionMethod":[` +
			refs.String() + `"./k"],"authentication":[` + refs.String() + method("./e") + `},"./k"]}`
	}
	decoded := func(entries int) *DIDDocument {
		var doc DIDDocument
		if err := json.Unmarshal([]byte(text(entries)), &doc); err != nil {
			t.Fatal(err)
		}
		return &doc
	}
	ask := map[string]func(*DIDDocument) error{
		"FindVerificationMethod": func(d *DIDDocument) error { _, err := FindVerificationMethod(d, d.ID+"/k"); return err },
		"MethodFor, listed":      func(d *DIDDocument) error { _, err := d.MethodFor("assertionMethod", d.ID+"/k"); return err },
		"MethodFor, embedded":    func(d *DIDDocument) error { _, err := d.MethodFor("authentication", d.ID+"/e"); return err },
		"RequireUsableToVerify": func(d *DIDDocument) error {
			return d.RequireUsableToVerify("assertionMethod", d.ID+"/k", nil)
		},
		"EnsureVMAuthorizedForPurpose": func(d *DIDDocument) error { return EnsureVMAuthorizedForPurpose(d, d.ID+"/k", "assertionMethod") },
	}
	for name, question := range ask {
		t.Run(name, func(t *testing.T) {
			count := func(entries int) float64 {
				r, err := decoded(entries).read()
				if err != nil {
					t.Fatal(err)
				}
				doc := r.DIDDocument
				return testing.AllocsPerRun(3, func() {
					if err := question(doc); err != nil {
						t.Fatal(err)
					}
				})
			}
			if each := (count(1+more) - count(1)) / more; each > 0.5 { // the race detector adds a few to a run, whatever the entries
				t.Errorf("each further entry adds %.2f allocations, want 0", each)
			}
		})
	}
	// A key costs the same however the document writes its id.
	written := func(entry, purpose string) float64 {
		short := `"./k"`
		if purpose == "authentication" {
			short = `"./e"` // the method embedded there
		}
		in := strings.ReplaceAll(text(1), short, `"`+entry+`"`)
		if purpose == "authentication" {
			// Listed too. MethodFor writes an error with fmt for a method that is only embedded, before it finds it there,
			// and fmt keeps its buffer in a sync.Pool, which drops some at random under the race detector.
			in = strings.Replace(in, `"verificationMethod":[`, `"verificationMethod":[`+method(entry)+`},`, 1)
		}
		var doc DIDDocument
		if err := json.Unmarshal([]byte(in), &doc); err != nil {
			t.Fatal(err)
		}
		read, err := doc.read()
		if err != nil {
			t.Fatal(err)
		}
		return testing.AllocsPerRun(100, func() {
			if vm, err := read.MethodFor(purpose, doc.ID+"/a/b/c/d/e/f/g/h/i/k"); err != nil || vm.ID != doc.ID+"/a/b/c/d/e/f/g/h/i/k" {
				t.Fatal(vm, err)
			}
		})
	}
	for _, purpose := range []string{"assertionMethod", "authentication"} {
		if plain, other := written("a/b/c/d/e/f/g/h/i/k", purpose), written("./a/b/c/d/e/f/g/h/i/k", purpose); other-plain > 0.5 {
			t.Errorf("%s: %.0f allocations for one spelling, %.0f for another", purpose, plain, other)
		}
	}

	inFields := strings.ReplaceAll(text(1), method("./e")+"},", "")
	plain := func() *DIDDocument {
		var doc DIDDocument
		if err := json.Unmarshal([]byte(inFields), &doc); err != nil {
			t.Fatal(err)
		}
		return &doc
	}
	doc := plain()
	doc.AssertionMethod[0], doc.AssertionMethod[1] = "./k", "./other"
	if err := ask["EnsureVMAuthorizedForPurpose"](doc); err != nil {
		t.Errorf("after the entries moved: %v", err)
	}
	if vm, err := doc.MethodFor("assertionMethod", "./k"); err != nil || vm.ID != doc.ID+"/k" {
		t.Errorf("after the entries moved: %v, %v", vm, err)
	}
	doc.AssertionMethod[0] = "./gone"
	if err := ask["EnsureVMAuthorizedForPurpose"](doc); !errors.Is(err, ErrMethodNotFound) {
		t.Errorf("after the entry is gone: %v, want ErrMethodNotFound", err)
	}
	doc = plain()
	doc.VerificationMethod[1].ID = "./gone"
	if err := ask["FindVerificationMethod"](doc); !errors.Is(err, ErrMethodNotFound) {
		t.Errorf("after the method got another id: %v, want ErrMethodNotFound", err)
	}
	doc = plain()
	doc.ID = "did:example:t"
	for _, name := range []string{"FindVerificationMethod", "EnsureVMAuthorizedForPurpose"} {
		if err := ask[name](doc); err != nil { // asked for under the new id
			t.Errorf("%s after the document got another id: %v", name, err)
		}
	}
	if _, err := FindVerificationMethod(doc, "did:example:s/k"); !errors.Is(err, ErrMethodNotFound) {
		t.Errorf("under the id it was decoded with: %v, want ErrMethodNotFound", err)
	}
	var full DIDDocument
	if err := json.Unmarshal([]byte(strings.ReplaceAll(inFields, `"./k"`, `"did:example:s#k"`)), &full); err != nil {
		t.Fatal(err)
	}
	full.ID = "did:example:t"
	if _, err := full.MethodFor("assertionMethod", "#k"); !errors.Is(err, ErrMethodNotFound) {
		t.Errorf("an id written in full, after the document got another: %v, want ErrMethodNotFound", err)
	}
}

// The selectors judge every key of a document, and take its id apart once for all of them.
func TestSelectLatestActiveVMForPurpose_TakesTheDocumentIDApartOnce(t *testing.T) {
	const more = 200
	now := time.Now()
	each := func(document string) float64 {
		allocs := func(keys int) float64 {
			doc := &DIDDocument{ID: document}
			for i := range keys {
				id := "/b#k" + strconv.Itoa(i)
				doc.VerificationMethod = append(doc.VerificationMethod, VerificationMethodEntry{ID: id, Controller: document, Type: "T", PublicKeyHex: secp256k1Generator},
					VerificationMethodEntry{ID: "/b#old" + strconv.Itoa(i), Revoked: &now})
				doc.AssertionMethod = append(doc.AssertionMethod, id)
			}
			return testing.AllocsPerRun(3, func() {
				if _, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod"); err != nil {
					t.Fatal(err)
				}
			})
		}
		// The check of the URL of a key grows with the URL, which holds the id of the document as written.
		url := testing.AllocsPerRun(3, func() {
			if _, err := vmurl.Document(document + "#k100"); err != nil {
				t.Fatal(err)
			}
		})
		return (allocs(1+more)-allocs(1))/more - url
	}
	// Taking the second id apart allocates twice more than the first; under -race a pool adds part of one at random.
	if plain, dotted := each("https://h.example/b"), each("https://h.example/a/../b"); dotted > plain+1 {
		t.Errorf("%.1f allocations for a key, and %.1f when the id of the document holds dot segments", plain, dotted)
	}
}
