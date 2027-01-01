package didcore

import (
	"encoding/json"
	"strings"
	"testing"
)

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

	if vm, err := SelectDefaultSigningVM(&d, "assertionMethod"); err != nil || vm.ID != "did:example:emb#key-2" {
		t.Errorf("SelectDefaultSigningVM = %+v, %v; want the embedded key-2", vm, err)
	}
	if vm, err := SelectLatestActiveVMForPurpose(&d, "assertionMethod"); err != nil || vm.ID != "did:example:emb#key-2" {
		t.Errorf("SelectLatestActiveVMForPurpose = %+v, %v; want the embedded key-2", vm, err)
	}
}
