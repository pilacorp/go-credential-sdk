package verificationmethod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
)

type docProvider struct{ doc *DIDDocument }

func (p docProvider) ResolveDocument(context.Context, string) (*DIDDocument, error) {
	return p.doc, nil
}

// A method that any entry of its id says is revoked, or that verificationMethod lists as
// expired, neither verifies nor signs.
// didresolver holds the same rule for its own reading and runs the same table.
func TestAnIDRevokedInAnyEntry(t *testing.T) {
	const did, id = "did:example:123", "did:example:123#key-1"
	if _, e := os.Stat("../../../digitalcredential/go.mod"); errors.Is(e, fs.ErrNotExist) {
		t.Skip("the table is in module digitalcredential, which a published root module does not hold")
	}
	raw, err := os.ReadFile("../../../digitalcredential/didresolver/testdata/revoked_entries.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Method map[string]any
		Cases  []struct {
			Name         string
			Accept       []string
			Verify, Sign bool
			Expired      bool // the refusal is the expiry of the entry read or of the listed one
			SignRevoked  bool `json:"sign_revoked"`
			Invalid      bool // refused when decoded
			Document     map[string]any
		}
	}
	if err := json.Unmarshal(raw, &table); err != nil || len(table.Cases) == 0 {
		t.Fatalf("%d cases, err = %v", len(table.Cases), err)
	}
	entry := func(m map[string]any) map[string]any {
		out := maps.Clone(table.Method)
		maps.Copy(out, m)
		return out
	}
	// decode reads members with the two relationships in each other's place when swap.
	decode := func(t *testing.T, members map[string]any, swap bool) *DIDDocument {
		out := maps.Clone(members)
		if swap {
			out["authentication"] = members["assertionMethod"]
			if delete(out, "assertionMethod"); members["authentication"] != nil {
				out["assertionMethod"] = members["authentication"]
			}
		}
		out["id"] = did
		body, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		var doc DIDDocument
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		return &doc
	}
	for _, tc := range table.Cases {
		for _, v := range tc.Document {
			list, _ := v.([]any)
			for i, e := range list {
				if m, ok := e.(map[string]any); ok {
					list[i] = entry(m)
				}
			}
		}
		listed, _ := tc.Document["verificationMethod"].([]any)
		beside := maps.Clone(tc.Document)
		beside["verificationMethod"] = append([]any{entry(map[string]any{"id": "#key-0"})}, listed...)
		beside["assertionMethod"] = append([]any{"#key-0"}, tc.Document["assertionMethod"].([]any)...)
		if tc.Invalid {
			tc.Document["id"] = did
			body, err := json.Marshal(tc.Document)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(body, new(DIDDocument)); err == nil {
				t.Errorf("%s: decoded, want an error", tc.Name)
			}
			continue
		}

		for _, purpose := range []string{"assertionMethod", "authentication"} {
			t.Run(tc.Name+", for "+purpose, func(t *testing.T) {
				swap := purpose == "authentication"
				doc := decode(t, tc.Document, swap)
				var accept didresolver.AcceptKeyFunc
				if tc.Accept != nil {
					if accept, err = didresolver.AcceptRevokedKeys(tc.Accept...); err != nil {
						t.Fatal(err)
					}
				}
				vm, err := doc.MethodFor(purpose, id)
				if err != nil {
					t.Fatal(err)
				}
				err = doc.RequireUsableToVerify(purpose, id, accept)
				if (err == nil) != tc.Verify || err != nil && errors.Is(err, ErrKeyRevoked) == tc.Expired {
					t.Errorf("verify: err = %v, want it to verify: %v", err, tc.Verify)
				}
				if err != nil && vm.Revoked == nil && strings.Contains(err.Error(), `another entry of verification method "`+id+`"`) == tc.Expired {
					t.Errorf("verify: %v; want it to blame another entry: %v", err, !tc.Expired)
				}
				if err != nil && tc.Expired && strings.Contains(err.Error(), "verificationMethod of the DID document lists") == vm.ExpiredAt(time.Now()) {
					t.Errorf("verify: %v; want it to name the entry that expired", err)
				}
				if err != nil && strings.Contains(tc.Name, "is not a time") && !strings.Contains(err.Error(), "its revoked or expires is not a time") {
					t.Errorf("verify: %v does not say what is wrong with the entry", err)
				}
				signExpired := tc.Expired && !tc.SignRevoked
				for _, pin := range []string{"", "key-1"} {
					if _, _, err := ResolveSigningVM(context.Background(), did, purpose, pin, docProvider{doc}); (err == nil) != tc.Sign || err != nil && errors.Is(err, ErrKeyRevoked) == signExpired {
						t.Errorf("sign, pinned %q: err = %v, want it to sign: %v, else ErrKeyRevoked: %v", pin, err, tc.Sign, !signExpired)
					}
				}
				if _, err := SelectDefaultSigningVM(doc, purpose); (err == nil) != tc.Sign || err != nil && errors.Is(err, ErrKeyRevoked) == signExpired {
					t.Errorf("select: err = %v, want a key: %v", err, tc.Sign)
				}
				// Beside a clean key-0, the later key-1 is picked only when it may sign.
				want := did + "#key-0"
				if tc.Sign {
					want = id
				}
				if vm, err := SelectDefaultSigningVM(decode(t, beside, swap), purpose); err != nil || vm.ID != want {
					t.Errorf("select beside key-0: %v, err = %v; want %s", vm, err, want)
				}
			})
		}
	}
}

// A document built in Go can list one id twice, which one read from JSON cannot: the
// expired entry refuses, whichever is read, and a verifier's own rule is asked about both.
func TestDIDDocument_IDListedTwiceAndExpiredOnce(t *testing.T) {
	const did, id = "did:example:a", "did:example:a#k"
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	entry := func(id string, expires *time.Time) VerificationMethodEntry {
		return VerificationMethodEntry{ID: id, Type: "JsonWebKey", Controller: did, Expires: expires}
	}
	for name, listed := range map[string][]VerificationMethodEntry{
		"expired first":             {entry(id, &past), entry(id, nil)},
		"expired last":              {entry(id, nil), entry(id, &past)},
		"expired first, relative":   {entry("#k", &past), entry(id, nil)},
		"expired last, relative":    {entry(id, nil), entry("#k", &past)},
		"clean first, and relative": {entry("#k", nil), entry(id, &past)},
	} {
		doc := &DIDDocument{ID: did, VerificationMethod: listed, AssertionMethod: []string{id}}
		if err := doc.RequireUsableToVerify("assertionMethod", id, nil); err == nil || !strings.Contains(err.Error(), "expired at 2020-01-01T00:00:00Z") {
			t.Errorf("%s: verify: err = %v", name, err)
		}
		if _, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "k", docProvider{doc}); err == nil || !strings.Contains(err.Error(), "expired at 2020-01-01T00:00:00Z") {
			t.Errorf("%s: sign: err = %v", name, err)
		}
		asked := 0
		if err := doc.RequireUsableToVerify("assertionMethod", id, func(k didresolver.KeyInfo) bool {
			if k.Expires.Equal(past) {
				asked++
			}
			return true
		}); err != nil || asked != 1 {
			t.Errorf("%s: a rule that accepts it: err = %v, asked %d times about the expired entry", name, err, asked)
		}
	}
}

// Decoding again into one variable keeps nothing of the first document.
func TestDIDDocument_SecondDecodeForgetsRevocations(t *testing.T) {
	const head = `{"id":"did:example:a","verificationMethod":[{"id":"#k","type":"JsonWebKey","controller":"did:example:a"}],"assertionMethod":["#k"]`
	var d DIDDocument
	for _, tc := range []struct {
		text string
		want error
	}{{head + `,"keyAgreement":[{"id":"#k","revoked":"2020-01-01T00:00:00Z"}]}`, ErrKeyRevoked}, {head + `}`, nil}} {
		if err := json.Unmarshal([]byte(tc.text), &d); err != nil {
			t.Fatal(err)
		}
		for _, url := range []string{"#k", "did:example:a#k"} {
			if err := d.RequireUsableToVerify("assertionMethod", url, nil); !errors.Is(err, tc.want) {
				t.Errorf("%s: %s: err = %v, want %v", tc.text, url, err, tc.want)
			}
		}
	}
	if err := d.RequireUsableToVerify("assertionMethod", "#j", nil); !errors.Is(err, ErrMethodNotFound) {
		t.Errorf("no such method: err = %v", err)
	}
	if err := (*DIDDocument)(nil).RequireUsableToVerify("assertionMethod", "#k", nil); !errors.Is(err, jose.ErrInvalidArgument) {
		t.Errorf("no document: err = %v", err)
	}
	if vm, err := (*DIDDocument)(nil).MethodFor("assertionMethod", "#k"); err == nil {
		t.Errorf("no document: MethodFor = %v, want an error", vm)
	}
}

// An entry is asked about once, also when the caller names it with a relative URL,
// and a time that cannot be read does not hide the reason.
func TestRequireUsableToVerify_AsksOnceAndNamesTheReason(t *testing.T) {
	var d DIDDocument
	if err := json.Unmarshal([]byte(`{"id":"did:example:a","verificationMethod":[{"id":"#k","type":"M","controller":"did:example:a","revoked":"2020-01-01T00:00:00Z","revocationReason":"superseded"},{"id":"#j","type":"M","controller":"did:example:a"},{"id":"did:example:b#k","type":"M","controller":"did:example:b"}],"keyAgreement":[{"id":"did:example:b#k","revoked":"2020-01-01T00:00:00Z"},{"id":"#j","revoked":"2020-01-01T00:00:00Z","revocationReason":"keyCompromise","expires":"soon"}]}`), &d); err != nil {
		t.Fatal(err)
	}
	asked := 0
	if err := d.RequireUsableToVerify("assertionMethod", "#k", func(k didresolver.KeyInfo) bool { asked++; return k.ID == "did:example:a#k" }); err != nil || asked != 1 {
		t.Errorf("err = %v, asked %d times; want nil, and once, about the absolute id", err, asked)
	}
	asked = 0
	if err := d.RequireUsableToVerify("assertionMethod", "did:example:b#k", func(didresolver.KeyInfo) bool { asked++; return true }); err != nil || asked != 2 {
		t.Errorf("id of another DID: err = %v, asked %d times; want nil and twice", err, asked)
	}
	if err := d.RequireUsableToVerify("assertionMethod", "#j", nil); !errors.Is(err, ErrKeyRevoked) || !strings.Contains(err.Error(), "keyCompromise") {
		t.Errorf("err = %v, want ErrKeyRevoked with the reason", err)
	}
}

// A document that says nothing but what the fields show is equal, once decoded, to the same one built in Go.
func TestDIDDocument_DecodedEqualsBuilt(t *testing.T) {
	var d DIDDocument
	if err := json.Unmarshal([]byte(`{"id":"did:example:a","assertionMethod":["#k"]}`), &d); err != nil {
		t.Fatal(err)
	}
	if want := (DIDDocument{ID: "did:example:a", AssertionMethod: []string{"#k"}}); !reflect.DeepEqual(d, want) {
		t.Errorf("decoded %#v, want %#v", d, want)
	}
}

// What the three relationships with no field revoke is written back, and nothing else of them: not a key, and no member
// that may hold a secret.
func TestDIDDocument_WritesBackOtherRelationships(t *testing.T) {
	const head = `{"id":"did:example:a","verificationMethod":[{"id":"#k","type":"T","controller":"did:example:a"}],"assertionMethod":["#k"]`
	const ended = `{"id":"#k","type":"T","controller":"did:example:a","revoked":"2020-01-01T00:00:00Z","expires":"2019-01-01T00:00:00Z","revocationReason":"superseded"}`
	const secrets = `"secretKeyJwk":{"d":"SECRET"},"privateKeyHex":"SECRET","PublicKeyJwk":{"d":"SECRET"},"publicKeyJwk":[{"d":"SECRET"}],"method":{"privateKeyMultibase":"SECRET"},"publicKeyMultibase":{"d":"SECRET"}`
	for _, name := range []string{"keyAgreement", "capabilityInvocation", "capabilityDelegation"} {
		for list, want := range map[string]struct {
			written string // "" when the relationship is left out
			usable  error
		}{
			`[]`:                            {"", nil},
			`["#k",{"id":"#j"}]`:            {"", nil},
			`[{"id":"#j",` + secrets + `}]`: {"", nil},
			`["#j",` + ended + `,"#k"]`:     {`[` + ended + `]`, ErrKeyRevoked},
			`[{"id":"#k","revoked":"2020-01-01T00:00:00Z",` + secrets + `}]`:     {`[{"id":"#k","revoked":"2020-01-01T00:00:00Z"}]`, ErrKeyRevoked},
			`[{"id":"#k","revoked":"-2020-01-01T00:00:00Z"}]`:                    {`[{"id":"#k","revoked":"-2020-01-01T00:00:00Z"}]`, ErrKeyRevoked}, // no time.Time writes it
			`[{"id":"#k","revoked":{"d":"SECRET"},"controller":{"d":"SECRET"}}]`: {`[{"id":"#k","revoked":"","controller":""}]`, ErrKeyRevoked},
			`[{"id":"#k","revocationReason":"superseded"}]`:                      {"", nil}, // revokes nothing without a time
			`[{"id":"#k","revocationReason":"keyCompromise"}]`:                   {`[{"id":"#k","revocationReason":"keyCompromise"}]`, nil},
			`[{"id":"#k","revoked":null}]`:                                       {`[{"id":"#k","revoked":""}]`, ErrKeyRevoked},
		} {
			text := head + `,"` + name + `":` + list + `}`
			for range 3 { // a cache may write and read it again and again
				var d DIDDocument
				if err := json.Unmarshal([]byte(text), &d); err != nil {
					t.Fatalf("%s: %v", text, err)
				}
				if err := d.RequireUsableToVerify("assertionMethod", "#k", nil); !errors.Is(err, want.usable) {
					t.Errorf("%s: to verify: %v, want %v", text, err, want.usable)
				}
				if _, err := SelectDefaultSigningVM(&d, "assertionMethod"); want.usable != nil && !errors.Is(err, want.usable) {
					t.Errorf("%s: to sign: %v, want %v", text, err, want.usable)
				}
				out, err := json.Marshal(d)
				if err != nil {
					t.Fatal(err)
				}
				var got map[string]any
				if err := json.Unmarshal(out, &got); err != nil {
					t.Fatal(err)
				}
				for _, other := range []string{"keyAgreement", "capabilityInvocation", "capabilityDelegation"} {
					is := got[other]
					var was any
					if other == name && want.written != "" {
						if err := json.Unmarshal([]byte(want.written), &was); err != nil {
							t.Fatal(err)
						}
					}
					if !reflect.DeepEqual(is, was) {
						t.Errorf("%s: %s is written in %s, want %s", text, other, out, want.written)
					}
				}
				if strings.Contains(string(out), "SECRET") {
					t.Errorf("%s: a secret is written in %s", text, out)
				}
				text = string(out)
			}
		}
	}
}

// What each of the three revokes is written, when more than one revokes.
func TestDIDDocument_WritesBackEachOtherRelationship(t *testing.T) {
	const others = `"capabilityDelegation":[{"id":"#c","revoked":"2020-01-03T00:00:00Z"}],` +
		`"capabilityInvocation":[{"id":"#b","revoked":"2020-01-02T00:00:00Z"}],` +
		`"keyAgreement":[{"id":"#a","revoked":"2020-01-01T00:00:00Z"},{"id":"#k","revocationReason":"keyCompromise"}]`
	var d DIDDocument
	if err := json.Unmarshal([]byte(`{"id":"did:example:a",`+others+`}`), &d); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	if err := errors.Join(json.Unmarshal(out, &got), json.Unmarshal([]byte(`{`+others+`}`), &want)); err != nil {
		t.Fatal(err)
	}
	for name := range want {
		if !reflect.DeepEqual(got[name], want[name]) {
			t.Errorf("%s is written in %s, want %v", name, out, want[name])
		}
	}
}

// A method that is refused leaves the variable as it was.
func TestVerificationMethodEntry_RefusedLeavesTheVariable(t *testing.T) {
	for _, member := range []string{"revoked", "expires"} {
		var vm VerificationMethodEntry
		if err := json.Unmarshal([]byte(`{"id":"#k","`+member+`":"2020-01-01"}`), &vm); err == nil || vm != (VerificationMethodEntry{}) {
			t.Errorf("a method whose %s is no dateTimeStamp: %v, leaves %+v", member, err, vm)
		}
	}
}

// A document that is refused leaves the variable as it was: what was read before, with what it revokes.
func TestDIDDocument_RefusedLeavesTheVariable(t *testing.T) {
	const method = `{"id":"#k","type":"T","controller":"did:example:a"}`
	const ended = `{"id":"#k","type":"T","controller":"did:example:a","revoked":"2020-01-01T00:00:00Z"}`
	const twoOfOneID = `{"id":"b","type":"T","controller":"did:example:a"},{"id":"./b","type":"U","controller":"did:example:a"}`
	good := `{"id":"did:example:a","verificationMethod":[` + method + `],"authentication":["#k"],"assertionMethod":["#k"],"keyAgreement":[` + ended + `]}`
	for _, refused := range []string{
		`{"id":"did:example:a","verificationMethod":[` + method + `],"authentication":["#k"],"assertionMethod":["#k",` + twoOfOneID + `],"keyAgreement":[` + ended + `]}`,
		`{"id":"did:example:a","verificationMethod":[` + method + `],"authentication":[` + ended + `],"assertionMethod":["#k",` + twoOfOneID + `]}`,
		`{"id":"did:example:a","verificationMethod":[` + method + `],"assertionMethod":["#k"],"authentication":[` + ended + `,` + twoOfOneID + `]}`,
	} {
		var fresh, used DIDDocument
		if err := json.Unmarshal([]byte(good), &used); err != nil {
			t.Fatal(err)
		}
		for name, d := range map[string]*DIDDocument{"a new variable": &fresh, "one that holds a document": &used} {
			if err := json.Unmarshal([]byte(refused), d); !errors.Is(err, ErrInvalidDocument) {
				t.Fatalf("%s: %v, want ErrInvalidDocument", refused, err)
			}
			if vm, err := SelectDefaultSigningVM(d, "assertionMethod"); err == nil {
				t.Errorf("%s, read into %s: %s signs", refused, name, vm.ID)
			}
		}
		if !reflect.DeepEqual(fresh, DIDDocument{}) {
			t.Errorf("%s: a new variable holds %+v", refused, fresh)
		}
		if err := used.RequireUsableToVerify("authentication", "#k", nil); !errors.Is(err, ErrKeyRevoked) {
			t.Errorf("%s: the document read before: %v, want ErrKeyRevoked", refused, err)
		}
	}
}

// An embedded entry revokes the id it resolves to (RFC 3986 §5.2), not another that ends as it does.
func TestDIDDocument_RevokedEntryOfAnotherID(t *testing.T) {
	for _, tc := range []struct {
		doc, revoked, id string
		want             error
	}{
		{"https://a.example/issuers/1", "k", "https://a.example/keys/k", nil},
		{"did:example:a", "k", "did:example:a/old/k", nil},
		{"did:example:a", "k", "did:example:a/k", ErrKeyRevoked},
		{"https://a.example/issuers/1", "k", "https://a.example/issuers/k", ErrKeyRevoked},
		{"did:example:a", "k", "did:example:a#x/k", nil},
		{"did:example:a", "k", "did:example:b/k", nil},
		{"did:example:a", "", "did:example:b#k", nil},
	} {
		text := fmt.Sprintf(`{"id":%q,"verificationMethod":[{"id":%q,"type":"","controller":""}],"authentication":[%[2]q],"assertionMethod":[{"id":%q,"type":"","controller":"","revoked":"2020-01-01T00:00:00Z"}]}`, tc.doc, tc.id, tc.revoked)
		var d DIDDocument
		if err := json.Unmarshal([]byte(text), &d); err != nil {
			if tc.want == nil || !errors.Is(err, ErrInvalidDocument) { // two methods of one id, which decoding may refuse already
				t.Errorf("%s beside a revoked %q in %s: %v", tc.id, tc.revoked, tc.doc, err)
			}
			past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
			d = DIDDocument{ID: tc.doc, VerificationMethod: []VerificationMethodEntry{{ID: tc.id}, {ID: tc.revoked, Revoked: &past}}}
			if tc.want != nil {
				tc.want = ErrInvalidDocument // nor does any lookup give one of the two
			}
		}
		if err := d.RequireUsableToVerify("authentication", tc.id, nil); !errors.Is(err, tc.want) {
			t.Errorf("%s beside a revoked %q in %s: err = %v, want %v", tc.id, tc.revoked, tc.doc, err, tc.want)
		}
	}
}

// CID 1.0 §2.3.1 to §2.3.5 make each relationship a set of methods, embedded or
// referenced, §2.2 makes the id of a method a string, and §3.3 has a document that
// does not conform refused.
func TestDecode_RelationshipsAreSets(t *testing.T) {
	const rest = `"type":"M","controller":"did:example:a","revoked":"2020-01-01T00:00:00Z"}`
	const method, noID = `{"id":"did:example:a#k",` + rest, "verification method id is missing or not a string"
	for _, name := range []string{"authentication", "assertionMethod", "keyAgreement", "capabilityInvocation", "capabilityDelegation"} {
		for value, want := range map[string]string{
			`null`: " is not an array", `"did:example:a#k"`: " is not an array", method: " is not an array",
			`["did:example:a#k",1]`:    " has an entry that is neither a string nor an object",
			`["did:example:a#k",null]`: " has an entry that is neither a string nor an object",
			`[{` + rest + `]`:          noID, `[{"@id":"did:example:a#k",` + rest + `]`: noID, `[{"ID":"did:example:a#k",` + rest + `]`: noID,
			`[{}]`: noID, `[{"id":"","type":"M","controller":"did:example:a"}]`: "",
			`[{"id":null,` + rest + `]`: noID, `[{"id":1,` + rest + `]`: noID, `[{"id":["did:example:a#k"],` + rest + `]`: noID, `[{"id":{},` + rest + `]`: noID,
			`[]`: "", `["did:example:a#k"]`: "", `[` + method + `]`: "",
		} {
			body := fmt.Sprintf(`{"id":"did:example:a",%q:%s}`, name, value)
			var doc DIDDocument
			err := json.Unmarshal([]byte(body), &doc)
			if want != "" && want != noID {
				want = name + want
			}
			if got := fmt.Sprint(err); (err == nil) != (want == "") || !strings.Contains(got, want) {
				t.Errorf("%s: err = %v, want %q", body, err, want)
			}
		}
	}
}

// The selectors judge many methods at once and keep only some entries of each id: an expired
// one must not hide a revoked one listed after it.
func TestSelectSigningVM_ExpiredThenRevokedReadsAsRevoked(t *testing.T) {
	const did, id = "did:example:a", "did:example:a#k"
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	entry := VerificationMethodEntry{ID: id, Type: "JsonWebKey", Controller: did}
	expired, revoked := entry, entry
	expired.Expires, revoked.Revoked = &past, &past
	doc := &DIDDocument{ID: did, VerificationMethod: []VerificationMethodEntry{expired, expired, revoked}, AssertionMethod: []string{id}}
	if _, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod"); !errors.Is(err, ErrKeyRevoked) {
		t.Errorf("err = %v, want ErrKeyRevoked", err)
	}
}
