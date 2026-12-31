package didcore

import (
	"encoding/json"
	"strings"
	"testing"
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

	if len(d.AssertionMethod) != 1 || d.AssertionMethod[0] != "did:example:emb#k1" {
		t.Fatalf("AssertionMethod = %v, want [did:example:emb#k1]", d.AssertionMethod)
	}

	if len(d.Authentication) != 2 {
		t.Fatalf("Authentication len = %d, want 2", len(d.Authentication))
	}
	if d.Authentication[0] != "did:example:emb#k2" {
		t.Errorf("Authentication[0] = %q, want did:example:emb#k2", d.Authentication[0])
	}
	if d.Authentication[1] != "did:example:emb#k3" {
		t.Errorf("Authentication[1] = %q, want did:example:emb#k3", d.Authentication[1])
	}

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
