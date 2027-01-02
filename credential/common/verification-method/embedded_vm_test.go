package verificationmethod

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

// TC-B07: DID document with embedded VM in assertionMethod.
func TestDIDDocument_UnmarshalEmbeddedVM(t *testing.T) {
	doc := `{
		"@context": ["https://www.w3.org/ns/did/v1"],
		"id": "did:example:emb",
		"verificationMethod": [],
		"assertionMethod": [
			{
				"id": "did:example:emb#k1",
				"type": "JsonWebKey",
				"controller": "did:example:emb",
				"publicKeyJwk": {"kty":"EC","crv":"P-256","x":"abc","y":"def"}
			}
		],
		"authentication": [
			"did:example:emb#k2",
			{
				"id": "did:example:emb#k3",
				"type": "JsonWebKey",
				"controller": "did:example:emb",
				"publicKeyJwk": {"kty":"EC","crv":"P-256","x":"ghi","y":"jkl"}
			}
		]
	}`

	var d DIDDocument
	if err := json.Unmarshal([]byte(doc), &d); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	// assertionMethod should contain the id string.
	if len(d.AssertionMethod) != 1 || d.AssertionMethod[0] != "did:example:emb#k1" {
		t.Fatalf("AssertionMethod = %v, want [did:example:emb#k1]", d.AssertionMethod)
	}

	// authentication should contain the string and the extracted id.
	if len(d.Authentication) != 2 {
		t.Fatalf("Authentication len = %d, want 2", len(d.Authentication))
	}
	if d.Authentication[0] != "did:example:emb#k2" {
		t.Errorf("Authentication[0] = %q, want did:example:emb#k2", d.Authentication[0])
	}
	if d.Authentication[1] != "did:example:emb#k3" {
		t.Errorf("Authentication[1] = %q, want did:example:emb#k3", d.Authentication[1])
	}

	// An embedded method is found for its relationship only.
	vm, err := d.MethodFor("assertionMethod", "did:example:emb#k1")
	if err != nil {
		t.Fatalf("MethodFor(assertionMethod, k1): %v", err)
	}
	if vm.Type != "JsonWebKey" || vm.PublicKeyJwk == nil {
		t.Errorf("VM k1 = %+v, want JsonWebKey with publicKeyJwk", vm)
	}
	if _, err := d.MethodFor("authentication", "did:example:emb#k1"); err == nil {
		t.Error("k1, embedded in assertionMethod, was found for authentication")
	}
	if _, err := d.MethodFor("authentication", "did:example:emb#k3"); err != nil {
		t.Errorf("MethodFor(authentication, k3): %v", err)
	}

	// Written back, each embedded method is the object it was.
	b, err := json.Marshal(&d)
	if err != nil {
		t.Fatal(err)
	}
	var back DIDDocument
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("re-read %s: %v", b, err)
	}
	if _, err := back.MethodFor("assertionMethod", "did:example:emb#k1"); err != nil {
		t.Errorf("after a round trip, k1 is gone: %s", b)
	}
}

// A document with only string references should still unmarshal.
func TestDIDDocument_UnmarshalStringOnlyRelationships(t *testing.T) {
	doc := `{
		"@context": ["https://www.w3.org/ns/did/v1"],
		"id": "did:example:str",
		"verificationMethod": [
			{"id": "did:example:str#k1", "type": "JsonWebKey", "controller": "did:example:str"}
		],
		"assertionMethod": ["did:example:str#k1"],
		"authentication": ["did:example:str#k1"]
	}`
	var d DIDDocument
	if err := json.Unmarshal([]byte(doc), &d); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(d.AssertionMethod) != 1 || d.AssertionMethod[0] != "did:example:str#k1" {
		t.Fatalf("AssertionMethod = %v, want [did:example:str#k1]", d.AssertionMethod)
	}
}

// Marshal round-trip: relationship arrays are written as string arrays.
func TestDIDDocument_MarshalRelationships(t *testing.T) {
	d := DIDDocument{
		Context:         []string{"https://www.w3.org/ns/did/v1"},
		ID:              "did:example:rt",
		AssertionMethod: []string{"did:example:rt#k1"},
		Authentication:  []string{"did:example:rt#k2"},
	}
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("re-unmarshal: %v", err)
	}
	// assertionMethod should be an array of strings.
	arr, ok := m["assertionMethod"].([]interface{})
	if !ok || len(arr) != 1 {
		t.Fatalf("assertionMethod = %v", m["assertionMethod"])
	}
	if s, ok := arr[0].(string); !ok || s != "did:example:rt#k1" {
		t.Errorf("assertionMethod[0] = %v, want did:example:rt#k1", arr[0])
	}
}

// An embedded method must name its id (CID 1.0 §2.2), and one id stands for
// one method: an embedded method that differs from the top-level method, or
// from another embedded method, with the same id is refused rather than one
// of them picked. didresolver reads the embedded one; picking the top-level
// one here would let the two paths take different keys from one document.
// An embedded method is read as written for its relationship (lead decision,
// CID 1.0 §3.4), as didresolver reads it; only two different methods of one
// id within one relationship, or one with no id, refuse the document.
func TestDIDDocument_EmbeddedVMReadAsWritten(t *testing.T) {
	const k1 = `{"id":"did:example:emb#k1","type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"abc","y":"def"}}`
	const k1Other = `{"id":"did:example:emb#k1","type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"zzz","y":"yyy"}}`
	const noID = `{"type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"abc","y":"def"}}`
	for _, tc := range []struct {
		name, vms, assertion, authentication string
		ok                                   bool
	}{
		{"embedded differs from top-level", "[" + k1 + "]", "[" + k1Other + "]", "[]", true},
		{"two relationships embed different methods", "[]", "[" + k1 + "]", "[" + k1Other + "]", true},
		{"one relationship embeds two different methods", "[]", "[" + k1 + "," + k1Other + "]", "[]", false},
		{"one relationship references a listed method and embeds another of its id", "[" + k1 + "]", `["did:example:emb#k1",` + k1Other + "]", "[]", false},
		{"embedded without id", "[]", "[" + noID + "]", "[]", false},
		{"same method embedded twice", "[]", "[" + k1 + "]", "[" + k1 + "]", true},
		{"embedded equal to top-level", "[" + k1 + "]", "[" + k1 + "]", "[]", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := `{"id":"did:example:emb","verificationMethod":` + tc.vms +
				`,"assertionMethod":` + tc.assertion + `,"authentication":` + tc.authentication + `}`
			var d DIDDocument
			err := json.Unmarshal([]byte(doc), &d)
			if tc.ok && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("accepted, VerificationMethod = %+v", d.VerificationMethod)
			}
		})
	}
}

// MethodFor takes a relative url for a listed method as for an embedded one,
// and an embedded method stays with its relationship when the list changes.
func TestDIDDocument_MethodForRelativeURLAndEditedList(t *testing.T) {
	const listed = `{"id":"did:example:emb#k1","type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"abc","y":"def"},"revoked":"2020-01-01T00:00:00Z"}`
	const embedded = `{"id":"did:example:emb#k1","type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"zzz","y":"yyy"}}`
	var d DIDDocument
	if err := json.Unmarshal([]byte(`{"id":"did:example:emb","verificationMethod":[`+listed+`],"assertionMethod":[`+embedded+`],"authentication":["#k1"]}`), &d); err != nil {
		t.Fatal(err)
	}
	if vm, err := d.MethodFor("authentication", "#k1"); err != nil || vm.Revoked == nil {
		t.Errorf("MethodFor(authentication, #k1) = %+v, %v; want the listed, revoked method", vm, err)
	}
	d.AssertionMethod = append([]string{"did:example:other#x"}, d.AssertionMethod...)
	if vm, err := d.MethodFor("assertionMethod", "did:example:emb#k1"); err != nil || vm.Revoked != nil {
		t.Errorf("after prepending to the list, MethodFor(assertionMethod, k1) = %+v, %v; want the embedded method", vm, err)
	}
	b, err := json.Marshal(&d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"x":"zzz"`) {
		t.Errorf("after prepending to the list, the embedded method is not written back: %s", b)
	}
}

// Decoded directly, not through HTTPResolver, a document is held to the same
// rule as on the DC path: two different listed methods of one id refuse it,
// and a member named in another case is not read.
func TestDIDDocument_DirectDecodeKeepsTheRule(t *testing.T) {
	const a = `{"id":"did:example:emb#k1","type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"abc","y":"def"}}`
	const b = `{"id":"did:example:emb#k1","type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"zzz","y":"yyy"}}`
	var d DIDDocument
	if err := json.Unmarshal([]byte(`{"id":"did:example:emb","verificationMethod":[`+a+`,`+b+`]}`), &d); err == nil {
		t.Error("two different listed methods of one id decoded")
	}
	const cased = `{"id":"did:example:emb#k1","type":"JsonWebKey","controller":"did:example:emb","PublicKeyJwk":{"kty":"EC","crv":"P-256","x":"abc","y":"def"}}`
	if err := json.Unmarshal([]byte(`{"id":"did:example:emb","assertionMethod":[`+cased+`]}`), &d); err != nil {
		t.Fatal(err)
	}
	if vm, err := d.MethodFor("assertionMethod", "did:example:emb#k1"); err != nil || vm.PublicKeyJwk != nil {
		t.Errorf("MethodFor = %+v, %v; want the method with no key, as PublicKeyJwk is not publicKeyJwk", vm, err)
	}
}

// The type reads back what it writes, a document with no methods included,
// and null leaves a DIDDocument value as it is, as encoding/json does.
func TestDIDDocument_ReadsBackItsOwnJSONAndNull(t *testing.T) {
	b, err := json.Marshal(DIDDocument{ID: "did:example:emb"})
	if err != nil {
		t.Fatal(err)
	}
	var back DIDDocument
	if err := json.Unmarshal(b, &back); err != nil {
		t.Errorf("re-read %s: %v", b, err)
	}
	var holder struct{ Doc DIDDocument }
	if err := json.Unmarshal([]byte(`{"Doc":null}`), &holder); err != nil {
		t.Errorf("null into a DIDDocument field: %v", err)
	}
}

// An empty list is written [] and a nil one left out, so the JSON decodes to
// what earlier versions wrote ([] and null): a hash over the decoded document,
// as authen-service takes for a provider, does not change.
func TestDIDDocument_MarshalKeepsEmptyLists(t *testing.T) {
	b, err := json.Marshal(DIDDocument{ID: "did:example:emb", VerificationMethod: []VerificationMethodEntry{}, AssertionMethod: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, want := range []string{`"verificationMethod":[]`, `"assertionMethod":[]`} {
		if !strings.Contains(got, want) {
			t.Errorf("Marshal = %s, want %s", got, want)
		}
	}
	if strings.Contains(got, `"authentication"`) {
		t.Errorf("Marshal = %s, want a nil authentication left out", got)
	}
	var back DIDDocument
	if err := json.Unmarshal(b, &back); err != nil {
		t.Errorf("re-read %s: %v", b, err)
	}
}

// A method written with a relative id is read as did#fragment, as on the DC
// path, whether the document was decoded or built in Go: it is found by its
// absolute URL, returned with that id and passes the controller check. The
// fields keep the ids as written.
func TestDIDDocument_RelativeIDsReadAbsolute(t *testing.T) {
	const did = "did:example:emb"
	const doc = `{"id":"did:example:emb","verificationMethod":[{"id":"#k1","type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"abc","y":"def"}}],"assertionMethod":["#k1",{"id":"#k2","type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"zzz","y":"yyy"}}]}`
	var decoded DIDDocument
	if err := json.Unmarshal([]byte(doc), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.AssertionMethod) != 2 || decoded.AssertionMethod[0] != "#k1" || decoded.AssertionMethod[1] != "#k2" || decoded.VerificationMethod[0].ID != "#k1" {
		t.Errorf("decoded ids = %q, %q; want them as written", decoded.AssertionMethod, decoded.VerificationMethod[0].ID)
	}
	goBuilt := DIDDocument{ID: did, VerificationMethod: []VerificationMethodEntry{{ID: "#k1", Type: "JsonWebKey", Controller: did}}, AssertionMethod: []string{"#k1"}}

	for name, d := range map[string]*DIDDocument{"decoded": &decoded, "built in Go": &goBuilt} {
		for _, url := range []string{did + "#k1", did + "#k2"} {
			if name == "built in Go" && url == did+"#k2" {
				continue
			}
			vm, err := d.MethodFor("assertionMethod", url)
			if err != nil {
				t.Errorf("%s: MethodFor(%s): %v", name, url, err)
				continue
			}
			if vm.ID != url {
				t.Errorf("%s: MethodFor(%s).ID = %q", name, url, vm.ID)
			}
			if err := RequireController(d, vm); err != nil {
				t.Errorf("%s: RequireController(%s): %v", name, url, err)
			}
			if err := EnsureVMAuthorizedForPurpose(d, vm.ID, "assertionMethod"); err != nil {
				t.Errorf("%s: EnsureVMAuthorizedForPurpose(%s): %v", name, url, err)
			}
		}
		if vm, err := SelectDefaultSigningVM(d, "authentication"); err == nil && vm.ID != did+"#k1" {
			t.Errorf("%s: SelectDefaultSigningVM(authentication).ID = %q, want %s#k1", name, vm.ID, did)
		}
		if vm, err := SelectLatestActiveVMForPurpose(d, "assertionMethod"); err != nil || !strings.HasPrefix(vm.ID, did+"#") {
			t.Errorf("%s: SelectLatestActiveVMForPurpose = %+v, %v; want an absolute id", name, vm, err)
		}
	}
	// The entry as the document holds it, relative id and all, belongs to it.
	if err := RequireController(&goBuilt, &goBuilt.VerificationMethod[0]); err != nil {
		t.Errorf("RequireController on the listed entry as written: %v", err)
	}
	if goBuilt.VerificationMethod[0].ID != "#k1" {
		t.Errorf("a lookup rewrote the document's own entry to %q", goBuilt.VerificationMethod[0].ID)
	}
}

// A document built in Go may list one id both ways, "#k1" and did#k1. The
// entry written in full is did#k1, as before relative ids were read absolute,
// and "#k1" names did#k1 on every lookup.
func TestDIDDocument_FullIDWinsOverRelative(t *testing.T) {
	const did = "did:example:amb"
	rel := VerificationMethodEntry{ID: "#k1", Type: "JsonWebKey", Controller: did, PublicKeyJwk: &JWK{Kty: "EC", Crv: "P-256", X: "relative", Y: "y"}}
	full := VerificationMethodEntry{ID: did + "#k1", Type: "JsonWebKey", Controller: did, PublicKeyJwk: &JWK{Kty: "EC", Crv: "P-256", X: "full", Y: "y"}}
	d := DIDDocument{ID: did, VerificationMethod: []VerificationMethodEntry{rel, full}, AssertionMethod: []string{did + "#k1"}}

	if vm, err := FindVerificationMethod(&d, did+"#k1"); err != nil || vm.PublicKeyJwk.X != "full" {
		t.Errorf("FindVerificationMethod(did#k1) = %+v, %v; want the entry written in full", vm, err)
	}
	if vm, err := d.MethodFor("assertionMethod", did+"#k1"); err != nil || vm.PublicKeyJwk.X != "full" {
		t.Errorf("MethodFor(did#k1) = %+v, %v; want the entry written in full", vm, err)
	}
	if vm, err := SelectLatestActiveVMForPurpose(&d, "assertionMethod"); err != nil || vm.PublicKeyJwk.X != "full" {
		t.Errorf("SelectLatestActiveVMForPurpose = %+v, %v; want the entry written in full", vm, err)
	}
	if vm, err := FindVerificationMethod(&d, "#k1"); err != nil || vm.PublicKeyJwk.X != "full" {
		t.Errorf("FindVerificationMethod(#k1) = %+v, %v; want the entry written in full", vm, err)
	}
	if vm, err := d.MethodFor("assertionMethod", "#k1"); err != nil || vm.PublicKeyJwk.X != "full" {
		t.Errorf("MethodFor(#k1) = %+v, %v; want the entry written in full", vm, err)
	}
	if vm, err := SelectVMForPurpose(&d, "assertionMethod", "#k1"); err != nil || vm.PublicKeyJwk.X != "full" {
		t.Errorf("SelectVMForPurpose(#k1) = %+v, %v; want the entry written in full", vm, err)
	}
	// The relationship grants did#k1 whichever way the caller or the list spells it.
	for _, refs := range [][]string{{did + "#k1"}, {"#k1"}} {
		g := DIDDocument{ID: did, VerificationMethod: []VerificationMethodEntry{full}, AssertionMethod: refs}
		for _, url := range []string{"#k1", did + "#k1"} {
			if err := EnsureVMAuthorizedForPurpose(&g, url, "assertionMethod"); err != nil {
				t.Errorf("EnsureVMAuthorizedForPurpose(%s) with list %q: %v", url, refs, err)
			}
		}
		if err := EnsureVMAuthorizedForPurpose(&g, "did:example:other#k1", "assertionMethod"); err == nil {
			t.Errorf("EnsureVMAuthorizedForPurpose granted another DID's #k1 with list %q", refs)
		}
	}
	// Only the relative entry: either spelling finds it, with its id made absolute.
	r := DIDDocument{ID: did, VerificationMethod: []VerificationMethodEntry{rel}}
	for _, url := range []string{"#k1", did + "#k1"} {
		if vm, err := FindVerificationMethod(&r, url); err != nil || vm.PublicKeyJwk.X != "relative" || vm.ID != did+"#k1" {
			t.Errorf("FindVerificationMethod(%s) on the relative entry alone = %+v, %v", url, vm, err)
		}
	}
}

// An embedded method is used by the selectors when the caller pins none,
// in place of or beside the methods verificationMethod lists.
func TestSelectors_UseEmbeddedMethods(t *testing.T) {
	const listed = `{"id":"did:example:emb#key-1","type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"abc","y":"def"}}`
	const embedded = `{"id":"did:example:emb#key-2","type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"zzz","y":"yyy"}}`
	var d DIDDocument
	if err := json.Unmarshal([]byte(`{"id":"did:example:emb","verificationMethod":[`+listed+`],"authentication":["#key-1"],"assertionMethod":[`+embedded+`]}`), &d); err != nil {
		t.Fatal(err)
	}
	// One listed method, but assertionMethod grants only the embedded one.
	if vm, err := SelectDefaultSigningVM(&d, "assertionMethod"); err != nil || vm.ID != "did:example:emb#key-2" {
		t.Errorf("SelectDefaultSigningVM = %+v, %v; want the embedded key-2", vm, err)
	}
	if vm, err := SelectLatestActiveVMForPurpose(&d, "assertionMethod"); err != nil || vm.ID != "did:example:emb#key-2" {
		t.Errorf("SelectLatestActiveVMForPurpose = %+v, %v; want the embedded key-2", vm, err)
	}
}

// An embedded method stands for its id only while its relationship still
// lists that id: once the id leaves the list, MethodFor reads verificationMethod.
func TestDIDDocument_MethodForDropsEmbeddedOnceUnlisted(t *testing.T) {
	const listed = `{"id":"did:example:emb#k1","type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"abc","y":"def"},"revoked":"2020-01-01T00:00:00Z"}`
	const embedded = `{"id":"did:example:emb#k1","type":"JsonWebKey","controller":"did:example:emb","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"zzz","y":"yyy"}}`
	var d DIDDocument
	if err := json.Unmarshal([]byte(`{"id":"did:example:emb","verificationMethod":[`+listed+`],"assertionMethod":[`+embedded+`]}`), &d); err != nil {
		t.Fatal(err)
	}
	d.AssertionMethod = nil
	if vm, err := d.MethodFor("assertionMethod", "did:example:emb#k1"); err != nil || vm.Revoked == nil {
		t.Errorf("MethodFor after the id left the list = %+v, %v; want the listed, revoked method", vm, err)
	}
}

// Two embedded methods, or an embedded and a listed one, whose ids come to one URL by
// a path are one method when they are equal, and none when they are not.
func TestMethodFor_TwoSpellingsOfOnePath(t *testing.T) {
	const did, url = "did:example:issuer", "did:example:issuer/key-1"
	method := func(id, x string) string {
		return `{"id":"` + id + `","type":"JsonWebKey","controller":"` + did + `","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"` + x + `","y":"y"}}`
	}
	for name, tc := range map[string]struct {
		listed, purpose string
		ok              bool
	}{
		"embedded twice, equal":            {"", method("key-1", "a") + "," + method(url, "a"), true},
		"embedded twice, two keys":         {"", method("key-1", "a") + "," + method(url, "b"), false},
		"embedded and by reference, equal": {method(url, "a"), method("key-1", "a") + `,"` + url + `"`, true},
		"embedded and by reference, keys":  {method(url, "b"), method("key-1", "a") + `,"` + url + `"`, false},
		"same spelling, equal":             {method(url, "a"), method("key-1", "a") + `,"key-1"`, true},
		"same spelling, no listed key":     {"", `"key-1",` + method("key-1", "a"), true},
		"listed under another key only":    {method(url, "b"), method("key-1", "a"), true},
		"two keys in the list, embedded":   {method("key-1", "a") + "," + method(url, "b"), method("key-1", "a"), false},
	} {
		var doc DIDDocument
		if err := json.Unmarshal([]byte(`{"id":"`+did+`","verificationMethod":[`+tc.listed+`],"assertionMethod":[`+tc.purpose+`]}`), &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		vm, err := doc.MethodFor("assertionMethod", url)
		if tc.ok != (err == nil) || !tc.ok && !errors.Is(err, ErrInvalidDocument) {
			t.Errorf("%s: err = %v, want ok %v", name, err, tc.ok)
		}
		if tc.ok && err == nil && vm.ID != url {
			t.Errorf("%s: id = %s, want %s", name, vm.ID, url)
		}
	}
}

func TestMethodFor_EmbeddedAndReferencedPath(t *testing.T) {
	const did, url = "did:example:s", "did:example:s/key-1"
	for _, id := range []string{"key-1", url} {
		listed := url
		if id == url {
			listed = "key-1"
		}
		embedded := `{"id":"` + id + `","type":"T","controller":"` + did + `","publicKeyHex":"02"}`
		ref := `"` + id + `"`
		for _, pair := range []string{embedded + "," + ref, ref + "," + embedded} {
			data := []byte(`{"id":"` + did + `","verificationMethod":[{"id":"` + listed + `","type":"T","controller":"` + did + `","publicKeyHex":"03"}],"assertionMethod":[` + pair + `]}`)
			check := func(data []byte) *DIDDocument {
				t.Helper()
				var doc DIDDocument
				if err := json.Unmarshal(data, &doc); err != nil {
					t.Fatal(err)
				}
				if vm, err := doc.MethodFor("assertionMethod", url); vm != nil || !errors.Is(err, ErrInvalidDocument) {
					t.Errorf("%s: got %v, %v", pair, vm, err)
				}
				return &doc
			}
			doc := check(data)
			doc.AssertionMethod = append([]string{"#extra"}, doc.AssertionMethod...)
			data, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			check(data)
			var out struct {
				AssertionMethod []any `json:"assertionMethod"`
			}
			if err = json.Unmarshal(data, &out); err != nil {
				t.Fatal(err)
			}
			_, firstRef := out.AssertionMethod[1].(string)
			_, secondRef := out.AssertionMethod[2].(string)
			if firstRef == secondRef || firstRef != strings.HasPrefix(pair, ref) {
				t.Errorf("lost reference order: %s", data)
			}
		}
	}
}

// A relationship may name one method any number of times; the document is another
// party's, so MethodFor must not read the method again for each.
func TestMethodFor_RepeatedReferenceIsReadOnce(t *testing.T) {
	const did, method = "did:example:issuer", `"type":"T","controller":"did:example:issuer","publicKeyHex":"02"}`
	allocs := func(times int) float64 {
		var doc DIDDocument
		refs := strings.Repeat(`,"key-1","`+did+`/key-1"`, times)
		if err := json.Unmarshal([]byte(`{"id":"`+did+`","verificationMethod":[{"id":"key-1",`+method+`],"assertionMethod":["key-1"`+refs+`]}`), &doc); err != nil {
			t.Fatal(err)
		}
		return testing.AllocsPerRun(5, func() {
			if _, err := doc.MethodFor("assertionMethod", did+"/key-1"); err != nil {
				t.Fatal(err)
			}
		})
	}
	if one, many := allocs(1), allocs(1000); many > one+5 {
		t.Errorf("%v allocations for 2001 references, %v for 3", many, one)
	}
}

// A key reported lost by one of two embedded spellings of an id is passed over in
// its other method, whichever spelling comes first.
func TestSelectDefaultSigningVM_LostInOneOfTwoSpellings(t *testing.T) {
	const did = "did:example:issuer"
	keys := testPublicKeys(t, 2)
	method := func(id string, key int, more string) string {
		return `{"id":"` + id + `","type":"T","controller":"` + did + `","publicKeyHex":"` + keys[key] + `"` + more + `}`
	}
	sound, lost := method("key-1", 0, ""), method(did+"/key-1", 0, `,"revoked":"2026-01-01T00:00:00Z"`)
	for name, embedded := range map[string]string{"sound first": sound + "," + lost, "lost first": lost + "," + sound} {
		var doc DIDDocument
		if err := json.Unmarshal([]byte(`{"id":"`+did+`","authentication":[`+embedded+`],"assertionMethod":[`+
			method("#key-8", 1, "")+","+method("#key-9", 0, "")+`]}`), &doc); err != nil {
			t.Fatal(err)
		}
		for format, choose := range map[string]func(*DIDDocument, string) (*VerificationMethodEntry, error){
			"JSON": SelectDefaultSigningVM, "JOSE": SelectDefaultJOSESigningVM,
		} {
			if vm, err := choose(&doc, "assertionMethod"); err != nil || vm.ID != did+"#key-8" {
				t.Errorf("%s, %s: %+v, %v; want #key-8", name, format, vm, err)
			}
		}
	}
}

func testPublicKeys(t *testing.T, n int) []string {
	t.Helper()
	keys := make([]string, n)
	for i := range keys {
		key, err := crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = hex.EncodeToString(crypto.CompressPubkey(&key.PublicKey))
	}
	return keys
}
