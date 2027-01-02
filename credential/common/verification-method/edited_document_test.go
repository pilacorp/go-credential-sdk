package verificationmethod

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// everyReader asks each function that answers from a document, and each that writes one, and returns what it says.
func everyReader(t *testing.T, d *DIDDocument) map[string]error {
	t.Helper()
	out := map[string]error{}
	for _, purpose := range purposes {
		for name, choose := range map[string]func(*DIDDocument, string) (*VerificationMethodEntry, error){
			"SelectDefaultSigningVM": SelectDefaultSigningVM, "SelectDefaultJOSESigningVM": SelectDefaultJOSESigningVM,
			"SelectLatestActiveVMForPurpose": SelectLatestActiveVMForPurpose,
			"SelectLatestActiveVMForKey": func(d *DIDDocument, p string) (*VerificationMethodEntry, error) {
				return SelectLatestActiveVMForKey(d, p, KeySecp256k1)
			},
			"SelectVMForPurpose": func(d *DIDDocument, p string) (*VerificationMethodEntry, error) { return SelectVMForPurpose(d, p, "k") },
			"MethodFor":          func(d *DIDDocument, p string) (*VerificationMethodEntry, error) { return d.MethodFor(p, "#k") },
			"ResolveSigningVM": func(d *DIDDocument, p string) (*VerificationMethodEntry, error) {
				vm, _, err := ResolveSigningVM(t.Context(), d.ID, p, "", oneDocument{d})
				return vm, err
			},
		} {
			_, out[name+" "+purpose] = choose(d, purpose)
		}
		out["RequireUsableToVerify "+purpose] = d.RequireUsableToVerify(purpose, "#k", nil)
		out["EnsureVMAuthorizedForPurpose "+purpose] = EnsureVMAuthorizedForPurpose(d, "#k", purpose)
	}
	_, out["FindVerificationMethod"] = FindVerificationMethod(d, "#k")
	out["RequireDocumentOf"] = RequireDocumentOf(d, d.ID)
	_, out["json.Marshal of a value"] = json.Marshal(*d)
	_, out["json.Marshal of a pointer"] = json.Marshal(d)
	return out
}

// edits are changes of each kind to the fields the rule for an edited document names.
func edits() map[string]func(*DIDDocument) {
	future := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	out := map[string]func(*DIDDocument){
		"another id":             func(d *DIDDocument) { d.ID = "did:example:b" },
		"the id in another form": func(d *DIDDocument) { d.ID = "//example:a" },
		"a method added": func(d *DIDDocument) {
			d.VerificationMethod = append(d.VerificationMethod, VerificationMethodEntry{ID: "#n"})
		},
		"a method taken out":          func(d *DIDDocument) { d.VerificationMethod = d.VerificationMethod[1:] },
		"the methods reordered":       func(d *DIDDocument) { slices.Reverse(d.VerificationMethod) },
		"no methods":                  func(d *DIDDocument) { d.VerificationMethod = nil },
		"id of a method":              func(d *DIDDocument) { d.VerificationMethod[0].ID = "did:example:a#k" },
		"type of a method":            func(d *DIDDocument) { d.VerificationMethod[0].Type = "U" },
		"controller of a method":      func(d *DIDDocument) { d.VerificationMethod[0].Controller = "did:example:b" },
		"hex key of a method":         func(d *DIDDocument) { d.VerificationMethod[0].PublicKeyHex = "02cc" },
		"multibase key of a method":   func(d *DIDDocument) { d.VerificationMethod[0].PublicKeyMultibase = "zQ3sh" },
		"JWK of a method, in place":   func(d *DIDDocument) { d.VerificationMethod[1].PublicKeyJwk.X = "AQ" },
		"JWK of a method taken out":   func(d *DIDDocument) { d.VerificationMethod[1].PublicKeyJwk = nil },
		"revoked of a method":         func(d *DIDDocument) { d.VerificationMethod[0].Revoked = &future },
		"revoked, in place":           func(d *DIDDocument) { *d.VerificationMethod[2].Revoked = future },
		"revoked taken out":           func(d *DIDDocument) { d.VerificationMethod[2].Revoked = nil },
		"reason of a method":          func(d *DIDDocument) { d.VerificationMethod[2].RevocationReason = "" },
		"expires of a method":         func(d *DIDDocument) { d.VerificationMethod[0].Expires = &future },
		"expires of one, in place":    func(d *DIDDocument) { *d.VerificationMethod[2].Expires = future },
		"lists in each other's place": func(d *DIDDocument) { d.Authentication, d.AssertionMethod = d.AssertionMethod, d.Authentication },
	}
	for name, list := range map[string]func(*DIDDocument) *[]string{
		"authentication":  func(d *DIDDocument) *[]string { return &d.Authentication },
		"assertionMethod": func(d *DIDDocument) *[]string { return &d.AssertionMethod },
	} {
		for edit, apply := range map[string]func([]string) []string{
			"an entry added":        func(l []string) []string { return append(l, "#other") },
			"an entry twice":        func(l []string) []string { return append(l, l[0]) },
			"an entry before":       func(l []string) []string { return append([]string{"#other"}, l...) },
			"the first taken out":   func(l []string) []string { return l[1:] },
			"the last taken out":    func(l []string) []string { return l[:len(l)-1] },
			"reordered":             func(l []string) []string { slices.Reverse(l); return l },
			"one in another form":   func(l []string) []string { l[0] = "did:example:a" + l[0]; return l },
			"none":                  func([]string) []string { return nil },
			"one only, written new": func([]string) []string { return []string{"//example:a#k"} },
		} {
			out[name+", "+edit] = func(d *DIDDocument) { l := list(d); *l = apply(*l) }
		}
	}
	return out
}

const (
	editedKey     = `"type":"T","controller":"did:example:a","publicKeyHex":"` + secp256k1Generator + `"`
	editedRevoked = `,"revoked":"2020-01-01T00:00:00Z"`
	editedMethods = `"verificationMethod":[{"id":"#k",` + editedKey + `},{"id":"#j","type":"JsonWebKey","controller":"did:example:a","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}},` +
		`{"id":"#old",` + editedKey + editedRevoked + `,"revocationReason":"superseded","expires":"2020-01-01T00:00:00Z"}]`
)

func decodedDocument(t *testing.T, members string) *DIDDocument {
	t.Helper()
	d := new(DIDDocument)
	if err := json.Unmarshal([]byte(`{"id":"did:example:a",`+members+`}`), d); err != nil {
		t.Fatalf("%s: %v", members, err)
	}
	return d
}

// A document that embeds a method, or revokes one where no field shows it, is read as it was decoded or not at all:
// whatever Go code changed of its id, its methods or its relationships, everything that reads or writes it gives one
// error. Nothing is guessed about what an entry left in a list means. Undone, the edit leaves no trace.
func TestDIDDocument_EditedAfterDecodingIsRefused(t *testing.T) {
	for name, members := range map[string]string{
		"embeds a method":                editedMethods + `,"authentication":["#k","#j"],"assertionMethod":["#k",{"id":"#e",` + editedKey + `}]`,
		"embeds the key under another":   editedMethods + `,"authentication":["#j",{"id":"#k",` + editedKey + `}],"assertionMethod":["#k","#j"]`,
		"embeds it revoked":              editedMethods + `,"authentication":[{"id":"#k",` + editedKey + editedRevoked + `},"#j"],"assertionMethod":["#j","#k"]`,
		"revokes it under keyAgreement":  editedMethods + `,"authentication":["#k","#j"],"assertionMethod":["#j","#k"],"keyAgreement":[{"id":"#k"` + editedRevoked + `}]`,
		"names a reason under a purpose": editedMethods + `,"authentication":["#k","#j"],"assertionMethod":["#j","#k"],"capabilityDelegation":[{"id":"#k","revocationReason":"keyCompromise"}]`,
	} {
		unedited := everyReader(t, decodedDocument(t, members))
		for question, err := range unedited {
			if errors.Is(err, ErrInvalidDocument) {
				t.Fatalf("%s, unedited: %s: %v", name, question, err)
			}
		}
		one := ""
		for edit, apply := range edits() {
			for form, edited := range map[string]*DIDDocument{"edited": decodedDocument(t, members), "a copy edited": func() *DIDDocument { d := *decodedDocument(t, members); return &d }()} {
				apply(edited)
				for question, err := range everyReader(t, edited) {
					if !errors.Is(err, ErrInvalidDocument) || !strings.Contains(fmt.Sprint(err), "was edited in Go after it was decoded") {
						t.Errorf("%s, %s, %s: %s: err = %v, want the error of an edited document", name, form, edit, question, err)
						continue
					}
					text := err.Error()
					if i := strings.Index(text, "DID document "); i >= 0 { // json.Marshal says which type it was writing
						text = text[i:]
					}
					if one == "" {
						one = text
					} else if text != one {
						t.Errorf("%s, %s: %s says %q, and another reader %q", name, edit, question, text, one)
					}
				}
			}
		}
		undone := decodedDocument(t, members)
		first, last := undone.AssertionMethod[0], undone.VerificationMethod[2]
		undone.AssertionMethod[0], undone.VerificationMethod[2].Revoked = "#x", nil
		revoked := *last.Revoked
		undone.AssertionMethod[0], undone.VerificationMethod[2].Revoked = first, &revoked
		for question, err := range everyReader(t, undone) {
			if fmt.Sprint(err) != fmt.Sprint(unedited[question]) {
				t.Errorf("%s, edit undone: %s: %v, want %v", name, question, err, unedited[question])
			}
		}
	}
}

// Each member of a method is copied when a document is decoded and compared when it is read, whatever it points to.
func TestVerificationMethodEntry_CloneAndSameEntryKnowEachMember(t *testing.T) {
	full := func() VerificationMethodEntry {
		at := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		return VerificationMethodEntry{ID: "a", Type: "a", Controller: "a", PublicKeyHex: "a", PublicKeyJwk: &JWK{Kty: "a"},
			PublicKeyMultibase: "a", Revoked: &at, RevocationReason: "a", Expires: &at}
	}
	if vm := full(); !sameEntry(vm, full()) || !sameEntry(vm, vm.clone()) {
		t.Error("two methods that say the same are not the same")
	}
	for i := range reflect.TypeFor[VerificationMethodEntry]().NumField() {
		name := reflect.TypeFor[VerificationMethodEntry]().Field(i).Name
		vm := full()
		member := reflect.ValueOf(&vm).Elem().Field(i)
		if member.IsZero() {
			t.Fatalf("%s: give it a value above", name)
		}
		if member.Kind() == reflect.Pointer {
			if copied := vm.clone(); reflect.ValueOf(copied).Field(i).Pointer() == member.Pointer() {
				t.Errorf("%s: a copy points to the value of the method it was made from", name)
			}
			member.Set(reflect.New(member.Type().Elem()))
			if sameEntry(vm, full()) {
				t.Errorf("%s: a method with another value is the same", name)
			}
		}
		member.SetZero()
		if sameEntry(vm, full()) || sameEntry(full(), vm) {
			t.Errorf("%s: a method without it is the same", name)
		}
	}
}

// A document that says all in its fields is one Go code may edit: each reader answers as for the same document built
// from its fields. So are the fields no key depends on, in any document.
func TestDIDDocument_EditedWithAllInItsFields(t *testing.T) {
	for _, members := range []string{
		editedMethods + `,"authentication":["#k","#j"],"assertionMethod":["#j","#k"]`,
		editedMethods + `,"authentication":["#k","#j"],"assertionMethod":["#j","#k"],"keyAgreement":["#k",{"id":"#x",` + editedKey + `}]`,
		editedMethods + `,"authentication":["#k","#j"],"assertionMethod":["#j","#k"],"keyAgreement":[{"id":"#k","revocationReason":"superseded"}]`,
	} {
		for edit, apply := range edits() {
			d := decodedDocument(t, members)
			apply(d)
			built := &DIDDocument{ID: d.ID, VerificationMethod: d.VerificationMethod, Authentication: d.Authentication, AssertionMethod: d.AssertionMethod}
			want := everyReader(t, built)
			for question, err := range everyReader(t, d) {
				if errors.Is(err, ErrInvalidDocument) || fmt.Sprint(err) != fmt.Sprint(want[question]) {
					t.Errorf("%s, %s: %s: %v, want %v", members, edit, question, err, want[question])
				}
			}
		}
	}
	d := decodedDocument(t, editedMethods+`,"assertionMethod":[{"id":"#k",`+editedKey+`}]`)
	d.Context, d.Controller, d.DIDDocumentMetadata = []string{"c"}, "did:example:b", map[string]any{"deactivated": false}
	if vm, err := d.MethodFor("assertionMethod", "#k"); err != nil || vm.PublicKeyHex != secp256k1Generator {
		t.Errorf("another controller: %v, %v", vm, err)
	}
	if _, err := json.Marshal(d); err != nil {
		t.Errorf("another controller: %v", err)
	}
}

// What a lookup returned is the caller's own: written through, it changes no answer of the document.
func TestDIDDocument_ReturnedMethodIsNoWayIn(t *testing.T) {
	const jwk = `"type":"JsonWebKey","controller":"did:example:a","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}`
	future := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	for name, members := range map[string]string{
		"embedded": `"assertionMethod":[{"id":"#k",` + jwk + editedRevoked + `}]`,
		"listed":   `"verificationMethod":[{"id":"#k",` + jwk + editedRevoked + `}],"assertionMethod":["#k",{"id":"#e",` + jwk + `}]`,
	} {
		d := decodedDocument(t, members)
		vm, err := d.MethodFor("assertionMethod", "#k")
		if err != nil {
			t.Fatal(err)
		}
		*vm.Revoked, vm.PublicKeyJwk.X = future, "AQ"
		err = d.RequireUsableToVerify("assertionMethod", "#k", nil)
		if !errors.Is(err, ErrKeyRevoked) && !errors.Is(err, ErrInvalidDocument) {
			t.Errorf("%s: %v, want the key revoked, or the document refused", name, err)
		}
		if again, err := d.MethodFor("assertionMethod", "#k"); err == nil && (again.PublicKeyJwk.X != "AA" || again.Revoked.Equal(future)) {
			t.Errorf("%s: the document now gives %+v", name, again)
		}
	}
}
