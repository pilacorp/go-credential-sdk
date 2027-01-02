package didresolver

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey"
)

// A method that any entry of its id says is revoked, or that verificationMethod lists as
// expired, does not verify, whichever
// entry assertionMethod names. credential/common/verification-method runs the same table.
func TestKeysRefusesAnIDRevokedInAnyEntry(t *testing.T) {
	raw, err := os.ReadFile("testdata/revoked_entries.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Method map[string]any
		Cases  []struct {
			Name     string
			Accept   []string
			Verify   bool
			Invalid  bool // the whole document is refused
			Document map[string]any
		}
	}
	if err := json.Unmarshal(raw, &table); err != nil || len(table.Cases) == 0 {
		t.Fatalf("%d cases, err = %v", len(table.Cases), err)
	}
	for _, tc := range table.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			tc.Document["id"] = testDID
			for _, v := range tc.Document {
				list, _ := v.([]any)
				for i, e := range list {
					if m, ok := e.(map[string]any); ok {
						list[i] = maps.Clone(table.Method)
						maps.Copy(list[i].(map[string]any), m)
					}
				}
			}
			rule := DefaultAcceptKey
			if tc.Accept != nil {
				if rule, err = AcceptRevokedKeys(tc.Accept...); err != nil {
					t.Fatal(err)
				}
			}
			var asked []KeyInfo
			keys, err := keysWith(t, tc.Document, func(k KeyInfo) bool { asked = append(asked, k); return rule(k) })
			if (err != nil) != tc.Invalid || (len(keys) == 1) != tc.Verify {
				t.Errorf("keys = %v, err = %v; want a key: %v", keys, err, tc.Verify)
			}
			if slices.ContainsFunc(asked, func(k KeyInfo) bool { return k.ID != testDID+"#key-1" }) {
				t.Errorf("asked about %+v", asked)
			}
		})
	}
}

// CID 1.0 §2.3.1 to §2.3.5 make each relationship a set of methods, embedded or
// referenced, §2.2 makes the id of a method a string, and §3.3 has a document that
// does not conform refused.
func TestCheckDocument_RelationshipsAreSets(t *testing.T) {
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
			var doc map[string]any
			if err := json.Unmarshal([]byte(body), &doc); err != nil {
				t.Fatal(err)
			}
			err := CheckDocument(doc, "did:example:a")
			if want != "" && want != noID {
				want = name + want
			}
			if got := fmt.Sprint(err); (err == nil) != (want == "") || !strings.Contains(got, want) {
				t.Errorf("%s: err = %v, want %q", body, err, want)
			}
		}
	}
}

// Two ids are one when they are one URL once made absolute (DID Core 1.0 §3.2.2, RFC 3986 §5.2), so a reference in
// another spelling names the key, and two methods in one list whose ids are one URL are refused unless they are equal.
func TestIDsAreComparedAsURLs(t *testing.T) {
	const jwk = `"publicKeyJwk":{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}`
	method := func(id, more string) string {
		return fmt.Sprintf(`{"id":%q,"type":"JsonWebKey","controller":%q,%s%s}`, id, testDID, jwk, more)
	}
	read := func(list, references string) ([]issuerkey.PublicKey, error) {
		var doc map[string]any
		if err := json.Unmarshal([]byte(fmt.Sprintf(`{"id":%q,"verificationMethod":[%s],"assertionMethod":[%s]}`, testDID, list, references)), &doc); err != nil {
			t.Fatal(err)
		}
		return keysWith(t, doc, DefaultAcceptKey)
	}
	other := "//" + strings.TrimPrefix(testDID, "did:") + "#key-1"
	for _, pair := range [][2]string{{testDID + "#key-1", other}, {"#key-1", other}, {other, "#key-1"}} {
		if keys, err := read(method(pair[0], ""), strconv.Quote(pair[1])); err != nil || len(keys) != 1 || keys[0].KID != testDID+"#key-1" {
			t.Errorf("%q referenced as %q: %v, %v; want the key under its full id", pair[0], pair[1], keys, err)
		}
	}
	for _, id := range []string{"./key-1", "/key-1", "a/../key-1", "../key-1", testDID + "/key-1", testDID + "/a/../key-1"} {
		if _, err := read(method("key-1", "")+","+method(id, ""), ""); err != nil {
			t.Errorf("one method listed as key-1 and %q: %v", id, err)
		}
		if _, err := read(method("key-1", "")+","+method(id, `,"expires":"2020-01-01T00:00:00Z"`), ""); err == nil {
			t.Errorf("two methods listed as key-1 and %q: accepted", id)
		}
		if _, err := read("", method("key-1", "")+","+method(id, `,"expires":"2020-01-01T00:00:00Z"`)); err == nil {
			t.Errorf("two methods embedded as key-1 and %q: accepted", id)
		}
	}
	for _, id := range []string{"#key-1", "key-1/", "a/key-1", "key%2D1", "KEY-1"} {
		if _, err := read(method("key-1", "")+","+method(id, `,"expires":"2020-01-01T00:00:00Z"`), ""); err != nil {
			t.Errorf("key-1 and %q, two ids: %v", id, err)
		}
	}
}
