package verificationmethod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// CID 1.0 §2.3: an element of a relationship is a method when it is an object and a reference when it is a string.
// Its id does not say which, in any spelling. verificationMethod lists key A, and the relationship embeds key B.
func TestDIDDocument_EntryKeepsItsMeaning(t *testing.T) {
	const did, a, b = "did:example:a", "02aa", "02bb"
	object := func(id, key string) string {
		return fmt.Sprintf(`{"id":%q,"type":"T","controller":%q,"publicKeyHex":%q}`, id, did, key)
	}
	for name, tc := range map[string]struct {
		listed string
		list   []string
		want   string // "" when the list names two methods
	}{
		"embedded in two spellings":              {"#k", []string{object("//example:a#k", b), object("#k", b)}, b},
		"embedded in two spellings, other order": {"#k", []string{object("#k", b), object("//example:a#k", b)}, b},
		"a path in two spellings":                {"k", []string{object("./k", b), object("k", b)}, b},
		"one of three named":                     {"k", []string{object("./k", b), `"k"`, object("k", b)}, ""},
		"named before, no fragment":              {did + "/k", []string{`"/k"`, object("/k", b)}, ""},
		"named after, no fragment":               {did + "/k", []string{object("/k", b), `"/k"`}, ""},
		"named before, in another spelling":      {"//example:a#k", []string{`"#k"`, object("#k", b)}, ""},
		"named and embedded, one key":            {"/k", []string{`"/k"`, object("/k", a)}, a},
	} {
		var d DIDDocument
		err := json.Unmarshal([]byte(fmt.Sprintf(`{"id":%q,"verificationMethod":[%s,%s],"assertionMethod":[%s]}`,
			did, object(tc.listed, a), object("#other", a), strings.Join(tc.list, ","))), &d)
		check := func(step string, d *DIDDocument) {
			t.Helper()
			if err == nil {
				var vm *VerificationMethodEntry
				if vm, err = d.MethodFor("assertionMethod", tc.listed); err == nil && vm.PublicKeyHex != tc.want {
					t.Errorf("%s, %s: key %s, want %q", name, step, vm.PublicKeyHex, tc.want)
				}
			}
			if (err == nil) != (tc.want != "") || err != nil && !errors.Is(err, ErrInvalidDocument) {
				t.Errorf("%s, %s: err = %v, want key %q", name, step, err, tc.want)
			}
			err = nil
		}
		refused := err != nil // decoding may refuse two methods of one id already
		check("as read", &d)
		if refused {
			continue
		}
		written, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		var back struct{ AssertionMethod []json.RawMessage }
		if err := json.Unmarshal(written, &back); err != nil || len(back.AssertionMethod) != len(tc.list) {
			t.Fatalf("%s: written %s, %v", name, written, err)
		}
		for i, element := range back.AssertionMethod {
			if string(element) != tc.list[i] {
				t.Errorf("%s: entry %d was %s and is written %s", name, i, tc.list[i], element)
			}
		}
		var again DIDDocument
		err = json.Unmarshal(written, &again)
		check("written and read again", &again)
	}
}

// oneDocument resolves every DID to one document.
type oneDocument struct{ doc *DIDDocument }

func (o oneDocument) ResolveDocument(context.Context, string) (*DIDDocument, error) {
	return o.doc, nil
}

// The id of the document itself names no key (RFC 3986 §5.2.2 for ""), however an entry writes it and whatever a
// second entry with it says: the next key signs, and no other reader gives one under it.
func TestDIDDocument_TheIDOfTheDocumentNamesNoKey(t *testing.T) {
	const keyK, keyDoc = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5", "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
	for document, spellings := range map[string][]string{
		"did:example:a":              {"", "did:example:a", "//example:a"},
		"https://a.example/b/../c/1": {"", "https://a.example/b/../c/1", "https://a.example/c/1", "1", "/c/1", "//a.example/c/1"},
	} {
		method := func(id, key, more string) string {
			return fmt.Sprintf(`{"id":%q,"type":"T","controller":%q,"publicKeyHex":%q%s}`, id, document, key, more)
		}
		for _, id := range spellings {
			own := method(id, keyDoc, "")
			revoked := method(document, keyDoc, `,"revoked":"2020-01-01T00:00:00Z"`)
			beside := id
			if id == document { // the didresolver of go.mod refuses it twice in full, see TestKeysReadsADocumentThatRepeatsItsOwnID there
				beside = ""
			}
			for _, members := range []string{
				`"verificationMethod":[%[2]s` + own + `],"assertionMethod":["` + id + `",%[3]q]`,
				`"verificationMethod":[%[2]s` + method("#other", keyK, "") + `],"assertionMethod":[` + own + `,%[3]q]`,
				`"verificationMethod":[%[2]s` + method("#other", keyK, "") + `],"assertionMethod":[` + revoked + `,` + method("", keyDoc, "") + `,%[3]q]`,
				`"verificationMethod":[%[2]s` + method("#other", keyK, "") + `],"assertionMethod":[` + revoked + `,` + method(beside, keyDoc, "") + `,%[3]q]`,
			} {
				// The next key, also one without a fragment that sorts before the document, or none.
				for next, want := range map[string]string{"#k": document + "#k", "about:key": "about:key", "#none": ""} {
					var listed string
					if want != "" {
						listed = method(next, keyK, "") + ","
					}
					text := fmt.Sprintf(`{"id":%[1]q,`+members+`}`, document, listed, next)
					var d DIDDocument
					if err := json.Unmarshal([]byte(text), &d); err != nil {
						t.Fatalf("%s: %v", text, err)
					}
					for name, choose := range map[string]func() (*VerificationMethodEntry, error){
						"default":      func() (*VerificationMethodEntry, error) { return SelectDefaultSigningVM(&d, "assertionMethod") },
						"default JOSE": func() (*VerificationMethodEntry, error) { return SelectDefaultJOSESigningVM(&d, "assertionMethod") },
						"latest":       func() (*VerificationMethodEntry, error) { return SelectLatestActiveVMForPurpose(&d, "assertionMethod") },
						"latest of a kind": func() (*VerificationMethodEntry, error) {
							return SelectLatestActiveVMForKey(&d, "assertionMethod", KeySecp256k1)
						},
					} {
						vm, err := choose()
						if want == "" && !errors.Is(err, ErrMethodNotFound) || want != "" && (err != nil || vm.ID != want) {
							t.Errorf("%s of %s: %v, %v; want %q", name, text, vm, err, want)
						}
					}
					for _, url := range spellings {
						if url != "" { // a pin "" is none
							if vm, _, err := ResolveSigningVM(t.Context(), document, "assertionMethod", url, oneDocument{&d}); err == nil {
								t.Errorf("pinned %q of %s: %v", url, text, vm)
							}
						}
						if vm, err := d.MethodFor("assertionMethod", url); !errors.Is(err, ErrMethodNotFound) {
							t.Errorf("MethodFor %q of %s: %v, %v; want ErrMethodNotFound", url, text, vm, err)
						}
						if vm, err := FindVerificationMethod(&d, url); err == nil {
							t.Errorf("FindVerificationMethod %q of %s: %v", url, text, vm)
						}
					}
				}
			}
		}
	}
}

// A document the rules for methods refuse is ErrInvalidDocument also for a caller that decodes it on its own.
func TestDIDDocument_RefusedAtDecodingIsInvalid(t *testing.T) {
	for _, members := range []string{
		`"keyAgreement":{}`, `"assertionMethod":{}`,
		`"verificationMethod":[{"id":"#k","type":"T","controller":"c"},{"id":"did:example:a#k","type":"U","controller":"c"}],"assertionMethod":["#k"]`,
	} {
		if err := json.Unmarshal([]byte(`{"id":"did:example:a",`+members+`}`), new(DIDDocument)); !errors.Is(err, ErrInvalidDocument) {
			t.Errorf("%s: err = %v, want ErrInvalidDocument", members, err)
		}
	}
}

// "1#k" beside a document id that ends in "/1" is a fragment of it: the id is not built again for each.
func TestDIDDocument_ReadsAFragmentWrittenAsAPathWithoutACopyOfTheID(t *testing.T) {
	const methods, more, copies = 500, 20000, 50
	allocated := func(length int) uint64 {
		method := `{"id":"1#k","type":"T","controller":"c"}`
		text := `{"id":"https://h/` + strings.Repeat("a", length) + `/1","verificationMethod":[` + strings.Repeat(method+",", methods) + method +
			`],"assertionMethod":[` + strings.Repeat(method+",", methods) + method + `]}`
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		var d DIDDocument
		if err := json.Unmarshal([]byte(text), &d); err != nil {
			t.Fatal(err)
		}
		if _, err := FindVerificationMethod(&d, "#k"); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	allocated(10) // whatever is set up once
	if short, long := allocated(10), allocated(10+more); long > short+copies*more {
		t.Errorf("an id %d bytes longer adds %d bytes, over %d copies of it, for %d methods", more, long-short, copies, 2*methods)
	}
}
