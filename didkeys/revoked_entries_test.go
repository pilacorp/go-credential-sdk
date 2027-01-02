package didkeys

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"testing"
	"time"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey"
)

type docProvider struct {
	doc *verificationmethod.DIDDocument
}

func (p docProvider) ResolveDocument(context.Context, string) (*verificationmethod.DIDDocument, error) {
	return p.doc, nil
}

// The table of didresolver and verificationmethod holds here too, where
// didresolver reads only what the decoded document writes back.
func TestKeysRefusesAnIDRevokedInAnyEntry(t *testing.T) {
	const did = "did:example:123"
	if _, e := os.Stat("../digitalcredential/go.mod"); errors.Is(e, fs.ErrNotExist) {
		t.Skip("the table is in module digitalcredential, which a published root module does not hold")
	}
	raw, err := os.ReadFile("../digitalcredential/didresolver/testdata/revoked_entries.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Method map[string]any
		Cases  []struct {
			Name     string
			Accept   []string
			Verify   bool
			Invalid  bool // refused when decoded
			Document map[string]any
		}
	}
	if err := json.Unmarshal(raw, &table); err != nil || len(table.Cases) == 0 {
		t.Fatalf("%d cases, err = %v", len(table.Cases), err)
	}
	for _, tc := range table.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			tc.Document["id"] = did
			for _, v := range tc.Document {
				list, _ := v.([]any)
				for i, e := range list {
					if m, ok := e.(map[string]any); ok {
						list[i] = maps.Clone(table.Method)
						maps.Copy(list[i].(map[string]any), m)
					}
				}
			}
			body, err := json.Marshal(tc.Document)
			if err != nil {
				t.Fatal(err)
			}
			var doc verificationmethod.DIDDocument
			if err := json.Unmarshal(body, &doc); (err != nil) != tc.Invalid {
				t.Fatal(err)
			} else if tc.Invalid {
				return
			}
			cfg := Config{Provider: docProvider{&doc}}
			if tc.Accept != nil {
				if cfg.AcceptKey, err = didresolver.AcceptRevokedKeys(tc.Accept...); err != nil {
					t.Fatal(err)
				}
			}
			r, err := NewResolverWithConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			keys, err := r.Keys(context.Background(), did)
			if err != nil || (len(keys) == 1) != tc.Verify {
				t.Errorf("keys = %v, err = %v; want a key: %v", keys, err, tc.Verify)
			}
		})
	}
}

// AcceptKey is asked once about each entry of an id, however many there are.
func TestKeysAsksAcceptKeyOncePerEntry(t *testing.T) {
	const did, key = "did:example:123", `{"id":"#k","type":"JsonWebKey","controller":"did:example:123","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}`
	const revoked = `,"revoked":"2020-01-01T00:00:00Z","revocationReason":"superseded"`
	for text, want := range map[string]int{
		`{"id":"` + did + `","verificationMethod":[` + key + revoked + `}],"assertionMethod":["#k"]}`:                                                                                    1,
		`{"id":"` + did + `","verificationMethod":[` + key + revoked + `}],"authentication":[` + key + revoked + `,"expires":"2999-01-01T00:00:00Z"}],"assertionMethod":[` + key + `}]}`: 3,
		`{"id":"` + did + `","verificationMethod":[` + key + `,"expires":"2020-01-01T00:00:00Z"}],"assertionMethod":[` + key + `}]}`:                                                     2,
		`{"id":"` + did + `","verificationMethod":[` + key + `,"expires":"2999-01-01T00:00:00Z"}],"assertionMethod":[` + key + `}]}`:                                                     1,
	} {
		var doc verificationmethod.DIDDocument
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			t.Fatal(err)
		}
		asked := 0
		r, err := NewResolverWithConfig(Config{Provider: docProvider{&doc}, AcceptKey: func(didresolver.KeyInfo) bool { asked++; return true }})
		if err != nil {
			t.Fatal(err)
		}
		if keys, err := r.Keys(context.Background(), did); err != nil || len(keys) != 1 || asked != want {
			t.Errorf("%s: %d keys, err = %v, AcceptKey asked %d times; want 1 key and %d times", text, len(keys), err, asked, want)
		}
	}
}

// The key is judged by the entry didresolver reads and by every other entry of its
// id, those of the relationships that the JSON handed to didresolver leaves out too.
func TestKeysRevokedInAnyRelationship(t *testing.T) {
	const did = "did:example:123"
	entry := func(id, more string) string {
		return `{"id":"` + id + `","type":"JsonWebKey","controller":"` + did + `","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}` + more + `}`
	}
	for _, read := range []string{"#k", did + "#k"} {
		for _, name := range []string{"", "verificationMethod", "authentication", "keyAgreement", "capabilityInvocation", "capabilityDelegation"} {
			for _, other := range []string{"#k", did + "#k"} {
				for form, text := range map[string]string{
					"embedded":     `"assertionMethod":[` + entry(read, "") + `]`,
					"by reference": `"verificationMethod":[` + entry(read, "") + `],"assertionMethod":["` + read + `"]`,
				} {
					if name == "verificationMethod" && form == "by reference" {
						continue // two entries of one id in one list: an invalid document
					}
					if name != "" {
						text += `,"` + name + `":[` + entry(other, `,"revoked":"2020-01-01T00:00:00Z"`) + `]`
					}
					var doc verificationmethod.DIDDocument
					if err := json.Unmarshal([]byte(`{"id":"`+did+`",`+text+`}`), &doc); err != nil {
						t.Fatal(err)
					}
					want := 1
					if name != "" {
						want = 0
					}
					r, err := NewResolver(docProvider{&doc})
					if err != nil {
						t.Fatal(err)
					}
					if keys, err := r.Keys(context.Background(), did); err != nil || len(keys) != want {
						t.Errorf("%s %s, %s revoked in %q: %d keys, err = %v; want %d", read, form, other, name, len(keys), err, want)
					}
				}
			}
		}
	}
}

// The expires of the key didresolver read reaches the default rule and the caller's.
func TestKeysReadsExpires(t *testing.T) {
	const did = "did:example:123"
	for at, want := range map[string]int{"2020-01-01T00:00:00Z": 0, "2999-01-01T00:00:00Z": 1} {
		var doc verificationmethod.DIDDocument
		if err := json.Unmarshal([]byte(`{"id":"`+did+`","assertionMethod":[{"id":"#k","type":"JsonWebKey","controller":"`+did+`","expires":"`+at+`","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}}]}`), &doc); err != nil {
			t.Fatal(err)
		}
		r, err := NewResolver(docProvider{&doc})
		if err != nil {
			t.Fatal(err)
		}
		if keys, err := r.Keys(context.Background(), did); err != nil || len(keys) != want {
			t.Errorf("expires %s: %d keys, err = %v; want %d", at, len(keys), err, want)
		}
		r, err = NewResolverWithConfig(Config{Provider: docProvider{&doc}, AcceptKey: func(k didresolver.KeyInfo) bool { return k.Expires.Format(time.RFC3339) == at }})
		if err != nil {
			t.Fatal(err)
		}
		if keys, err := r.Keys(context.Background(), did); err != nil || len(keys) != 1 {
			t.Errorf("a rule that wants expires %s: %d keys, err = %v; want 1", at, len(keys), err)
		}
	}
}

// A provider that edits the document it decoded can leave an entry that is either of two methods: no key of the
// document is given, as for one that does not conform.
func TestKeysOfAnEditedDocumentWithTwoMethodsOfOneID(t *testing.T) {
	const did = "did:example:a"
	listed, embedded := p256VM(did, "k"), p256VM(did, "k")
	one, err := json.Marshal(embedded)
	if err != nil {
		t.Fatal(err)
	}
	doc := verificationmethod.DIDDocument{}
	if err := json.Unmarshal([]byte(`{"id":"`+did+`","assertionMethod":[`+string(one)+`]}`), &doc); err != nil {
		t.Fatal(err)
	}
	doc.VerificationMethod = []verificationmethod.VerificationMethodEntry{listed}
	doc.AssertionMethod = []string{"//example:a#k"}
	keys, err := keysOf(t, docProvider{&doc})
	if len(keys) != 0 || !errors.Is(err, issuerkey.ErrNoUsableKey) || !errors.Is(err, verificationmethod.ErrInvalidDocument) {
		t.Fatalf("keys = %v, err = %v; want ErrNoUsableKey and ErrInvalidDocument", kids(keys), err)
	}
}
