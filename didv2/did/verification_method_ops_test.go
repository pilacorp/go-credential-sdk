package did

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
)

func TestAddVerificationMethod_AssignsSequentialID(t *testing.T) {
	doc := GenerateDIDDocument("0x02", "did:nda:0x0000000000000000000000000000000000000001", "", "did:nda:0xissuer", DIDTypePeople, nil)

	id, err := doc.AddVerificationMethod(VerificationMethod{
		PublicKeyHex: "0x03",
	}, []VerificationPurpose{PurposeAuthentication})
	if err != nil {
		t.Fatalf("AddVerificationMethod err: %v", err)
	}
	if id != doc.Id+"#key-2" {
		t.Fatalf("expected #key-2, got %s", id)
	}
}

// A number below the highest may have named a key the document held before, so a
// key added without an id does not get it.
func TestAddVerificationMethod_LeavesAGapInTheNumbers(t *testing.T) {
	doc := docWith(hexVM("#key-1", kHex), hexVM("#key-9", otherHex))

	kid, err := doc.AddVerificationMethod(VerificationMethod{PublicKeyMultibase: pMultikey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := keysDID + "#key-10"; kid != want {
		t.Errorf("id %q, want %q", kid, want)
	}
}

func TestAddVerificationMethodPurposes_RejectUnknownKid(t *testing.T) {
	doc := GenerateDIDDocument("0x02", "did:nda:0x0000000000000000000000000000000000000001", "", "did:nda:0xissuer", DIDTypePeople, nil)

	if err := doc.AddVerificationMethodPurposes(doc.Id+"#key-9", []VerificationPurpose{PurposeAuthentication}); err == nil {
		t.Fatalf("expected error")
	}
}

func TestRemoveVerificationMethodPurposes_RejectUnknownKid(t *testing.T) {
	doc := GenerateDIDDocument("0x02", "did:nda:0x0000000000000000000000000000000000000001", "", "did:nda:0xissuer", DIDTypePeople, nil)

	if err := doc.RemoveVerificationMethodPurposes(doc.Id+"#key-9", []VerificationPurpose{PurposeAuthentication}); err == nil {
		t.Fatalf("expected error")
	}
}

func TestRotateVerificationMethod_CopiesPurposesAndRevokesOld(t *testing.T) {
	doc := GenerateDIDDocument("0x02", "did:nda:0x0000000000000000000000000000000000000001", "", "did:nda:0xissuer", DIDTypePeople, nil)

	old := doc.Id + "#key-1"
	newID, err := doc.RotateVerificationMethod(old, VerificationMethod{PublicKeyHex: "0x04"}, "superseded", time.Now().UTC())
	if err != nil {
		t.Fatalf("RotateVerificationMethod err: %v", err)
	}
	if newID != doc.Id+"#key-2" {
		t.Fatalf("expected #key-2, got %s", newID)
	}
	if doc.FindVerificationMethod(old).Revoked == nil {
		t.Fatalf("expected old key revoked")
	}
	if !containsKidRef(doc.Authentication, newID, doc.Id) {
		t.Fatalf("expected new key in authentication")
	}
	if !containsKidRef(doc.AssertionMethod, newID, doc.Id) {
		t.Fatalf("expected new key in assertionMethod")
	}
}

// TestAddPurposes_DedupesFragmentAndFull guards against duplicate refs when
// a caller adds a purpose using a fragment kid that already exists as the
// canonical full-URL form (or vice versa). Each VM must appear at most once
// in any relationship array.
func TestAddPurposes_DedupesFragmentAndFull(t *testing.T) {
	doc := GenerateDIDDocument("0x02", "did:nda:0x0000000000000000000000000000000000000001", "", "did:nda:0xissuer", DIDTypePeople, nil)

	// #key-1 is already in both arrays (full URL form, from GenerateDIDDocument).
	// Adding again via fragment must NOT duplicate.
	if err := doc.AddVerificationMethodPurposes("#key-1", []VerificationPurpose{PurposeAuthentication, PurposeAssertionMethod}); err != nil {
		t.Fatalf("AddVerificationMethodPurposes err: %v", err)
	}
	if len(doc.Authentication) != 1 {
		t.Fatalf("authentication: expected 1 entry, got %d: %v", len(doc.Authentication), doc.Authentication)
	}
	if len(doc.AssertionMethod) != 1 {
		t.Fatalf("assertionMethod: expected 1 entry, got %d: %v", len(doc.AssertionMethod), doc.AssertionMethod)
	}
}

// TestAddPurposes_NormalizesToFullURL guards that any add op writes the
// canonical full-URL form, never the fragment shorthand, regardless of how
// the caller supplied the kid.
func TestAddPurposes_NormalizesToFullURL(t *testing.T) {
	doc := GenerateDIDDocument("0x02", "did:nda:0x0000000000000000000000000000000000000001", "", "did:nda:0xissuer", DIDTypePeople, nil)

	// Add a 2nd VM without any purpose, then grant via fragment kid.
	id, err := doc.AddVerificationMethod(VerificationMethod{PublicKeyHex: "0x03"}, nil)
	if err != nil {
		t.Fatalf("AddVerificationMethod err: %v", err)
	}
	if err := doc.AddVerificationMethodPurposes("#key-2", []VerificationPurpose{PurposeAuthentication}); err != nil {
		t.Fatalf("AddVerificationMethodPurposes err: %v", err)
	}

	// Authentication must contain only canonical full-URL references.
	for _, ref := range doc.Authentication {
		if !startsWithDID(ref, doc.Id+"#") {
			t.Fatalf("expected canonical full-URL ref, got fragment-form: %s", ref)
		}
	}

	// And the new VM must be present exactly once.
	count := 0
	for _, ref := range doc.Authentication {
		if ref == id {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 entry for %s, got %d", id, count)
	}
}

// TestRemovePurpose_MatchesFragmentAndFull guards that the kid passed to
// remove resolves both fragment and full-URL refs already in the array,
// rather than only the exact string the caller supplied.
func TestRemovePurpose_MatchesFragmentAndFull(t *testing.T) {
	doc := GenerateDIDDocument("0x02", "did:nda:0x0000000000000000000000000000000000000001", "", "did:nda:0xissuer", DIDTypePeople, nil)
	key2, err := doc.AddVerificationMethod(VerificationMethod{PublicKeyHex: "0x03"}, []VerificationPurpose{PurposeAuthentication})
	if err != nil {
		t.Fatalf("AddVerificationMethod err: %v", err)
	}

	// Caller passes fragment; array currently holds the canonical full URL.
	if err := doc.RemoveVerificationMethodPurposes("#key-1", []VerificationPurpose{PurposeAuthentication}); err != nil {
		t.Fatalf("RemoveVerificationMethodPurposes err: %v", err)
	}
	if !slices.Equal(doc.Authentication, []string{key2}) {
		t.Fatalf("expected only %s in authentication after remove, got %v", key2, doc.Authentication)
	}
}

// CID 1.0 §2.3.1 and §2.3.2: a purpose list that is present has one or more
// methods. A refused call changes neither list.
func TestRemovePurpose_KeepsAMethodInEachList(t *testing.T) {
	const key1, key2 = keysDID + "#key-1", keysDID + "#key-2"
	auth, both := []VerificationPurpose{PurposeAuthentication}, []VerificationPurpose{PurposeAuthentication, PurposeAssertionMethod}
	doc := func(first VerificationMethod, authentication, assertion []string) *DIDDocument {
		d := docWith(first, hexVM("#key-2", otherHex))
		d.Authentication, d.AssertionMethod = authentication, assertion
		return d
	}
	live := hexVM("#key-1", kHex)
	dead := revoked(live, "superseded", t1)

	for name, tc := range map[string]struct {
		doc      *DIDDocument
		kid      string
		purposes []VerificationPurpose
		empties  string // the purpose the error names; "" when the call succeeds
		wantAuth []string
		wantAsrt []string
	}{
		"only method, by fragment":           {doc(live, []string{key1}, []string{key2}), "#key-1", auth, "authentication", nil, nil},
		"only method, by full id":            {doc(live, []string{"#key-1"}, []string{key2}), key1, auth, "authentication", nil, nil},
		"only method, listed twice":          {doc(live, []string{key1, "#key-1"}, []string{key2}), "#key-1", auth, "authentication", nil, nil},
		"only method, already revoked":       {doc(dead, []string{key1}, []string{key2}), "#key-1", auth, "authentication", nil, nil},
		"both, the second would be empty":    {doc(live, []string{key1, key2}, []string{key1}), "#key-1", both, "assertionMethod", nil, nil},
		"both, one already empty":            {doc(live, []string{}, []string{key1}), "#key-1", both, "assertionMethod", nil, nil},
		"another method listed":              {doc(live, []string{key1, key2}, []string{key1}), "#key-1", auth, "", []string{key2}, []string{key1}},
		"another method listed, but revoked": {doc(dead, []string{key1, key2}, []string{key1}), "#key-2", auth, "", []string{key1}, []string{key1}},
		"not listed":                         {doc(live, []string{key2}, []string{key1}), "#key-1", auth, "", []string{key2}, []string{key1}},
		"not listed, the list is empty":      {doc(live, []string{}, []string{key1}), "#key-1", auth, "", []string{}, []string{key1}},
		"no list":                            {doc(live, nil, []string{key1}), "#key-1", auth, "", nil, []string{key1}},
	} {
		t.Run(name, func(t *testing.T) {
			// Cloned: a refused call must not write into the document's arrays.
			before := *tc.doc
			before.Authentication, before.AssertionMethod = slices.Clone(before.Authentication), slices.Clone(before.AssertionMethod)
			err := tc.doc.RemoveVerificationMethodPurposes(tc.kid, tc.purposes)

			if tc.empties != "" {
				if err == nil || !strings.HasPrefix(err.Error(), tc.empties+" ") || !strings.Contains(err.Error(), "#key-1") {
					t.Errorf("error %v does not name %s and the method", err, tc.empties)
				}
				tc.wantAuth, tc.wantAsrt = before.Authentication, before.AssertionMethod
			} else if err != nil {
				t.Fatal(err)
			}
			// DeepEqual tells nil from empty: null and [] have different hashes.
			if !reflect.DeepEqual(tc.doc.Authentication, tc.wantAuth) || !reflect.DeepEqual(tc.doc.AssertionMethod, tc.wantAsrt) {
				t.Errorf("lists %#v and %#v, want %#v and %#v", tc.doc.Authentication, tc.doc.AssertionMethod, tc.wantAuth, tc.wantAsrt)
			}
		})
	}
}

// TestRotate_NoDuplicateAfterPurposeReplacement guards against the rotate
// flow producing duplicate refs when both AddVerificationMethod (which wrote
// the new kid into the relationship arrays) and replacePurposeRefs (which
// rewrites oldID → newID) touch the same array.
func TestRotate_NoDuplicateAfterPurposeReplacement(t *testing.T) {
	doc := GenerateDIDDocument("0x02", "did:nda:0x0000000000000000000000000000000000000001", "", "did:nda:0xissuer", DIDTypePeople, nil)

	old := doc.Id + "#key-1"
	newID, err := doc.RotateVerificationMethod(old, VerificationMethod{PublicKeyHex: "0x04"}, "superseded", time.Now().UTC())
	if err != nil {
		t.Fatalf("RotateVerificationMethod err: %v", err)
	}

	for _, arr := range [][]string{doc.Authentication, doc.AssertionMethod} {
		count := 0
		for _, ref := range arr {
			if ref == newID {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("expected new ID %s exactly once, got %d in %v", newID, count, arr)
		}
	}
}

// startsWithDID is a tiny test helper to assert a ref is in canonical form.
func startsWithDID(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

// mixedDoc builds a document that carries both key material kinds, mirroring
// what GenerateDID publishes: #key-1 secp256k1 hex, #key-2 P-256 Multikey.
func mixedDoc(t *testing.T) *DIDDocument {
	t.Helper()

	p256, err := NewP256MultikeyVM(testDID, "#key-2", p256PubFromSecretMultibase(t, w3cP256SecretMultibase))
	if err != nil {
		t.Fatalf("NewP256MultikeyVM: %v", err)
	}
	return GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil, NewSpec(p256))
}

// TestAddVerificationMethod_AcceptsMultikey guards that a P-256 Multikey VM
// can be added to a document that already holds a secp256k1 VM — the whole
// point of a mixed verificationMethod list.
func TestAddVerificationMethod_AcceptsMultikey(t *testing.T) {
	doc := mixedDoc(t)

	vm, err := NewP256MultikeyVM(doc.Id, "#key-3", freshP256Pub(t))
	if err != nil {
		t.Fatalf("NewP256MultikeyVM: %v", err)
	}
	vm.Type = ""

	id, err := doc.AddVerificationMethod(vm, []VerificationPurpose{PurposeAssertionMethod})
	if err != nil {
		t.Fatalf("AddVerificationMethod: %v", err)
	}
	added := doc.FindVerificationMethod(id)
	if added == nil {
		t.Fatalf("added VM not found: %s", id)
	}
	if added.Type != multikeyVMType {
		t.Fatalf("expected type %s defaulted from multibase, got %s", multikeyVMType, added.Type)
	}
	if added.PublicKeyHex != "" {
		t.Fatalf("Multikey VM must not carry hex: %q", added.PublicKeyHex)
	}
	if !containsKidRef(doc.AssertionMethod, id, doc.Id) {
		t.Fatalf("expected %s in assertionMethod", id)
	}
}

// TestAddVerificationMethod_RejectsAmbiguousKeyMaterial guards the mutual
// exclusivity declared on VerificationMethod, and that a publicKeyJwk without
// its coordinates is not accepted.
func TestAddVerificationMethod_RejectsAmbiguousKeyMaterial(t *testing.T) {
	doc := mixedDoc(t)

	for name, vm := range map[string]VerificationMethod{
		"none": {},
		"hex+multibase": {
			PublicKeyHex:       "0x03aa",
			PublicKeyMultibase: w3cP256PublicMultibase,
		},
		"jwk without x, y": {
			PublicKeyJwk: map[string]any{"kty": "EC", "crv": "P-256"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := doc.AddVerificationMethod(vm, nil); err == nil {
				t.Fatalf("expected error for %s key material", name)
			}
		})
	}
}

// TestAddVerificationMethod_DuplicateKeyPerField guards that duplicate
// detection compares the right field, and that an empty field never counts as
// a match against another VM's empty field.
func TestAddVerificationMethod_DuplicateKeyPerField(t *testing.T) {
	doc := mixedDoc(t)

	dup, err := NewP256MultikeyVM(doc.Id, "#key-9", p256PubFromSecretMultibase(t, w3cP256SecretMultibase))
	if err != nil {
		t.Fatalf("NewP256MultikeyVM: %v", err)
	}
	if _, err := doc.AddVerificationMethod(dup, nil); err == nil {
		t.Fatalf("expected duplicate multibase key to be rejected")
	}

	// A fresh multibase key must still go in: the secp VM's empty multibase
	// field must not match anything.
	fresh, err := NewP256MultikeyVM(doc.Id, "", freshP256Pub(t))
	if err != nil {
		t.Fatalf("NewP256MultikeyVM: %v", err)
	}
	fresh.Id = ""
	if _, err := doc.AddVerificationMethod(fresh, nil); err != nil {
		t.Fatalf("expected distinct multibase key to be accepted: %v", err)
	}
}

// TestAddVerificationMethod_DuplicateSecpAcrossEncodings guards that the same
// secp256k1 key does not slip in twice as compressed and uncompressed hex.
func TestAddVerificationMethod_DuplicateSecpAcrossEncodings(t *testing.T) {
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	compressed := hex.EncodeToString(crypto.CompressPubkey(&priv.PublicKey))
	uncompressed := hex.EncodeToString(crypto.FromECDSAPub(&priv.PublicKey))

	doc := GenerateDIDDocument("0x"+compressed, testDID, "", testIssuer, DIDTypePeople, nil)

	if _, err := doc.AddVerificationMethod(VerificationMethod{PublicKeyHex: "0x" + uncompressed}, nil); err == nil {
		t.Fatalf("expected the same key in uncompressed form to be rejected")
	}
}

// TestAddVerificationMethodPurposes_RejectsRevoked guards that a retired key
// cannot be handed new purposes.
func TestAddVerificationMethodPurposes_RejectsRevoked(t *testing.T) {
	doc := mixedDoc(t)

	if err := doc.RevokeVerificationMethod("#key-2", "superseded", time.Time{}); err != nil {
		t.Fatalf("RevokeVerificationMethod: %v", err)
	}
	if err := doc.AddVerificationMethodPurposes("#key-2", []VerificationPurpose{PurposeAuthentication}); err == nil {
		t.Fatalf("expected revoked VM to reject new purposes")
	}
}

// TestAddVerificationMethod_UnsupportedPurposeLeavesDocUntouched guards that a
// rejected call does not append the VM anyway.
func TestAddVerificationMethod_UnsupportedPurposeLeavesDocUntouched(t *testing.T) {
	doc := mixedDoc(t)
	before := len(doc.VerificationMethod)

	if _, err := doc.AddVerificationMethod(VerificationMethod{PublicKeyHex: "0x03aa"}, []VerificationPurpose{"keyAgreement"}); err == nil {
		t.Fatalf("expected unsupported purpose to be rejected")
	}
	if len(doc.VerificationMethod) != before {
		t.Fatalf("document mutated by a failed add: %d -> %d VMs", before, len(doc.VerificationMethod))
	}
}

// freshP256Pub returns a random P-256 public key, distinct from the W3C vector.
func freshP256Pub(t *testing.T) *ecdsa.PublicKey {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	return &priv.PublicKey
}

// TestAddVerificationMethod_RejectsTypeKeyMaterialMismatch guards that a
// caller-supplied type cannot contradict the key material it is published
// with — a Multikey VM labelled secp256k1 would send verifiers to the wrong
// suite.
func TestAddVerificationMethod_RejectsTypeKeyMaterialMismatch(t *testing.T) {
	doc := mixedDoc(t)

	vm, err := NewP256MultikeyVM(doc.Id, "#key-3", freshP256Pub(t))
	if err != nil {
		t.Fatalf("NewP256MultikeyVM: %v", err)
	}
	vm.Type = secp256k1VMType

	if _, err := doc.AddVerificationMethod(vm, nil); err == nil {
		t.Fatalf("expected a Multikey VM typed as secp256k1 to be rejected")
	}

	// The matching type stays accepted.
	vm.Type = multikeyVMType
	if _, err := doc.AddVerificationMethod(vm, nil); err != nil {
		t.Fatalf("AddVerificationMethod with matching type: %v", err)
	}
}

// TestAddVerificationMethod_PublishesCIDContext guards that adding a Multikey
// VM to a document that had none also declares the context defining Multikey
// and publicKeyMultibase — GenerateDIDDocument only sees the VMs present at
// creation.
func TestAddVerificationMethod_PublishesCIDContext(t *testing.T) {
	doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil)

	if slices.Contains(doc.Context, cidContext) {
		t.Fatalf("a secp256k1-only document should not declare %s: %v", cidContext, doc.Context)
	}

	vm, err := NewP256MultikeyVM(doc.Id, "", freshP256Pub(t))
	if err != nil {
		t.Fatalf("NewP256MultikeyVM: %v", err)
	}
	if _, err := doc.AddVerificationMethod(vm, nil); err != nil {
		t.Fatalf("AddVerificationMethod: %v", err)
	}
	if !slices.Contains(doc.Context, cidContext) {
		t.Fatalf("expected %s in @context, got %v", cidContext, doc.Context)
	}

	// A second Multikey VM must not duplicate the entry.
	second, err := NewP256MultikeyVM(doc.Id, "", freshP256Pub(t))
	if err != nil {
		t.Fatalf("NewP256MultikeyVM: %v", err)
	}
	if _, err := doc.AddVerificationMethod(second, nil); err != nil {
		t.Fatalf("AddVerificationMethod: %v", err)
	}
	if n := slices.Index(doc.Context, cidContext); n < 0 || slices.Contains(doc.Context[n+1:], cidContext) {
		t.Fatalf("expected %s exactly once, got %v", cidContext, doc.Context)
	}
	if doc.Context[0] != "https://www.w3.org/ns/did/v1" {
		t.Fatalf("DID Core requires did/v1 first, got %v", doc.Context)
	}
}

// Documents were published with security/v1 before did/v1, and their hash, which
// covers the order, is on chain. They stay valid, and no operation reorders them.
func TestPublishedContextOrderIsKept(t *testing.T) {
	const security, didV1 = "https://w3id.org/security/v1", "https://www.w3.org/ns/did/v1"
	add := func(doc *DIDDocument) (string, error) {
		vm, err := NewP256MultikeyVM(doc.Id, "", freshP256Pub(t))
		if err != nil {
			return "", err
		}
		return doc.AddVerificationMethod(vm, []VerificationPurpose{PurposeAuthentication})
	}
	for name, op := range map[string]func(doc *DIDDocument) error{
		"none": func(*DIDDocument) error { return nil },
		"add":  func(doc *DIDDocument) error { _, err := add(doc); return err },
		"add hex": func(doc *DIDDocument) error {
			_, err := doc.AddVerificationMethod(VerificationMethod{PublicKeyHex: otherHex}, nil)
			return err
		},
		"revoke": func(doc *DIDDocument) error {
			return doc.RevokeVerificationMethod("#key-1", "keyCompromise", time.Time{})
		},
		"rotate": func(doc *DIDDocument) error {
			vm, err := NewP256MultikeyVM(doc.Id, "", freshP256Pub(t))
			if err == nil {
				_, err = doc.RotateVerificationMethod("#key-1", vm, "superseded", time.Time{})
			}
			return err
		},
		"purposes": func(doc *DIDDocument) error {
			kid, err := add(doc)
			if err == nil {
				err = doc.AddVerificationMethodPurposes(kid, []VerificationPurpose{PurposeAssertionMethod})
			}
			if err == nil {
				err = doc.RemoveVerificationMethodPurposes(kid, []VerificationPurpose{PurposeAssertionMethod})
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil)
			doc.Context = []string{security, didV1}
			if err := op(doc); err != nil {
				t.Fatal(err)
			}
			if err := doc.Validate(); err != nil {
				t.Errorf("Validate: %v", err)
			}
			want := []string{security, didV1}
			if name != "none" && name != "add hex" {
				want = append(want, cidContext)
			}
			if !slices.Equal(doc.Context, want) {
				t.Errorf("@context = %q, want %q", doc.Context, want)
			}
		})
	}
}

// An operation appends the context that defines the terms it writes when the document
// does not declare it, and leaves what it declares alone. The JSON of the document
// gives the context in each form it can have.
func TestMethodContextIsAppended(t *testing.T) {
	const didV1, security, cid = `"https://www.w3.org/ns/did/v1"`, `"https://w3id.org/security/v1"`, `"https://www.w3.org/ns/cid/v1"`
	const object = `{"ex":"https://ex.org/"}`
	add := func(vm VerificationMethod) func(*DIDDocument) error {
		return func(doc *DIDDocument) error {
			_, err := doc.AddVerificationMethod(vm, nil)
			return err
		}
	}
	rotate := func(kid string, vm VerificationMethod) func(*DIDDocument) error {
		return func(doc *DIDDocument) error {
			_, err := doc.RotateVerificationMethod(kid, vm, "superseded", time.Time{})
			return err
		}
	}
	revoke := func(kid string) func(*DIDDocument) error {
		return func(doc *DIDDocument) error {
			return doc.RevokeVerificationMethod(kid, "keyCompromise", time.Time{})
		}
	}
	hexKey, multikey := VerificationMethod{PublicKeyHex: otherHex}, VerificationMethod{PublicKeyMultibase: pMultikey}
	revokedAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	revokedHex := VerificationMethod{PublicKeyHex: otherHex, Revoked: &revokedAt}
	authentication := []VerificationPurpose{PurposeAuthentication}

	// #key-1 of the document is a publicKeyHex method, #key-2 a Multikey.
	for name, tc := range map[string]struct {
		op             func(doc *DIDDocument) error
		declared, want string
	}{
		"add hex":                       {add(hexKey), `[` + didV1 + `]`, `[` + didV1 + `]`},
		"add hex, one string":           {add(hexKey), didV1, `[` + didV1 + `]`},
		"add hex, after cid/v1":         {add(hexKey), `[` + didV1 + `,` + cid + `]`, `[` + didV1 + `,` + cid + `]`},
		"add revoked hex":               {add(revokedHex), `[` + didV1 + `]`, `[` + didV1 + `,` + security + `]`},
		"add revoked hex, one string":   {add(revokedHex), didV1, `[` + didV1 + `,` + security + `]`},
		"add revoked hex, an object":    {add(revokedHex), `[` + didV1 + `,` + object + `]`, `[` + didV1 + `,` + object + `,` + security + `]`},
		"add revoked hex, declared":     {add(revokedHex), `[` + security + `,` + object + `,` + didV1 + `]`, `[` + security + `,` + object + `,` + didV1 + `]`},
		"add JsonWebKey":                {add(VerificationMethod{PublicKeyJwk: pJWK()}), `[` + didV1 + `]`, `[` + didV1 + `,` + cid + `]`},
		"add JsonWebKey, declared":      {add(VerificationMethod{PublicKeyJwk: pJWK()}), `[` + cid + `,` + didV1 + `]`, `[` + cid + `,` + didV1 + `]`},
		"rotate hex to hex":             {rotate("#key-1", hexKey), `[` + didV1 + `]`, `[` + didV1 + `,` + security + `,` + cid + `]`},
		"rotate hex to Multikey":        {rotate("#key-1", multikey), `[` + didV1 + `]`, `[` + didV1 + `,` + cid + `,` + security + `]`},
		"rotate Multikey to hex":        {rotate("#key-2", hexKey), `[` + didV1 + `]`, `[` + didV1 + `,` + cid + `]`},
		"revoke hex":                    {revoke("#key-1"), `[` + didV1 + `]`, `[` + didV1 + `,` + security + `,` + cid + `]`},
		"revoke hex, after cid/v1":      {revoke("#key-1"), `[` + didV1 + `,` + cid + `]`, `[` + didV1 + `,` + cid + `,` + security + `]`},
		"revoke hex, declared":          {revoke("#key-1"), `[` + didV1 + `,` + security + `]`, `[` + didV1 + `,` + security + `,` + cid + `]`},
		"revoke Multikey":               {revoke("#key-2"), `[` + didV1 + `]`, `[` + didV1 + `,` + cid + `]`},
		"grant a purpose of a hex key":  {func(doc *DIDDocument) error { return doc.AddVerificationMethodPurposes("#key-1", authentication) }, `[` + didV1 + `]`, `[` + didV1 + `]`},
		"take a purpose from a hex key": {func(doc *DIDDocument) error { return doc.RemoveVerificationMethodPurposes("#key-1", authentication) }, `[` + didV1 + `]`, `[` + didV1 + `]`},
	} {
		t.Run(name, func(t *testing.T) {
			p256, err := NewP256MultikeyVM(testDID, "#key-2", freshP256Pub(t))
			if err != nil {
				t.Fatal(err)
			}
			doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil)
			doc.VerificationMethod = append(doc.VerificationMethod, p256)
			doc.Authentication = []string{testDID + "#key-1", testDID + "#key-2"}
			if err := json.Unmarshal([]byte(tc.declared), &doc.Context); err != nil {
				t.Fatal(err)
			}
			if err := tc.op(doc); err != nil {
				t.Fatal(err)
			}
			if got, err := json.Marshal(doc.Context); err != nil || string(got) != tc.want {
				t.Errorf("@context = %s, %v, want %s", got, err, tc.want)
			}
		})
	}
}

// A key held in two forms gets the context of both when it is revoked, whichever
// form comes first.
func TestRevokingBothFormsDeclaresBothContexts(t *testing.T) {
	const didV1, security, cid = "https://www.w3.org/ns/did/v1", "https://w3id.org/security/v1", "https://www.w3.org/ns/cid/v1"
	for first, want := range map[string]ContextList{
		"publicKeyHex": {didV1, security, cid},
		"JsonWebKey":   {didV1, cid, security},
	} {
		t.Run(first, func(t *testing.T) {
			doc := GenerateDIDDocument(otherHex, testDID, "", testIssuer, DIDTypePeople, nil)
			jwk, err := NewSecp256k1JsonWebKeyVM(testDID, "#key-2", otherHex)
			if err != nil {
				t.Fatal(err)
			}
			doc.VerificationMethod = append(doc.VerificationMethod, jwk)
			if first == "JsonWebKey" {
				slices.Reverse(doc.VerificationMethod)
			}
			doc.Context = ContextList{didV1}
			if err := doc.RevokeVerificationMethod("#key-1", "keyCompromise", time.Time{}); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(doc.Context, want) {
				t.Errorf("@context = %q, want %q", doc.Context, want)
			}
		})
	}
}

// Two copies of a document share its lists. Adding to one leaves the other alone,
// also when the lists have room for more.
func TestAddVerificationMethod_LeavesACopyAlone(t *testing.T) {
	doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil)
	doc.Context = append(make(ContextList, 0, 4), "https://www.w3.org/ns/did/v1")
	doc.VerificationMethod = slices.Grow(doc.VerificationMethod, 4)
	one, two := *doc, *doc

	revokedAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, err := one.AddVerificationMethod(VerificationMethod{PublicKeyHex: otherHex, Revoked: &revokedAt}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := two.AddVerificationMethod(VerificationMethod{PublicKeyMultibase: pMultikey}, nil); err != nil {
		t.Fatal(err)
	}

	if want := (ContextList{"https://www.w3.org/ns/did/v1", "https://w3id.org/security/v1"}); !slices.Equal(one.Context, want) {
		t.Errorf("@context of the first copy = %q, want %q", one.Context, want)
	}
	if got := one.VerificationMethod[1].PublicKeyHex; got != otherHex {
		t.Errorf("the method added to the first copy holds %q, want %q", got, otherHex)
	}
}

// A document built without @context gets the one GenerateDIDDocument writes, the
// DID context first, from every operation that changes a document.
func TestMissingContextStartsWithDIDContext(t *testing.T) {
	hexKey := []string{"https://www.w3.org/ns/did/v1", "https://w3id.org/security/v1"}
	withCID := []string{"https://www.w3.org/ns/did/v1", "https://w3id.org/security/v1", "https://www.w3.org/ns/cid/v1"}
	authentication := []VerificationPurpose{PurposeAuthentication}
	add := func(vm VerificationMethod) func(*DIDDocument) error {
		return func(doc *DIDDocument) error {
			_, err := doc.AddVerificationMethod(vm, authentication)
			return err
		}
	}
	rotate := func(vm VerificationMethod) func(*DIDDocument) error {
		return func(doc *DIDDocument) error {
			_, err := doc.RotateVerificationMethod("#key-1", vm, "superseded", time.Time{})
			return err
		}
	}
	for name, tc := range map[string]struct {
		op   func(doc *DIDDocument) error
		want []string
	}{
		"add hex":         {add(VerificationMethod{PublicKeyHex: otherHex}), hexKey},
		"add Multikey":    {add(VerificationMethod{PublicKeyMultibase: pMultikey}), withCID},
		"add JsonWebKey":  {add(VerificationMethod{PublicKeyJwk: pJWK()}), withCID},
		"rotate hex":      {rotate(VerificationMethod{PublicKeyHex: otherHex}), withCID},
		"rotate Multikey": {rotate(VerificationMethod{PublicKeyMultibase: pMultikey}), withCID},
		"revoke": {func(doc *DIDDocument) error {
			return doc.RevokeVerificationMethod("#key-1", "keyCompromise", time.Time{})
		}, withCID},
		"grant a purpose": {func(doc *DIDDocument) error {
			doc.Authentication = nil
			return doc.AddVerificationMethodPurposes("#key-1", authentication)
		}, hexKey},
		"take a purpose": {func(doc *DIDDocument) error {
			doc.Authentication = append(doc.Authentication, testDID+"#key-9")
			return doc.RemoveVerificationMethodPurposes("#key-1", authentication)
		}, hexKey},
	} {
		for form, empty := range map[string][]string{"nil": nil, "empty": {}} {
			t.Run(name+"/"+form, func(t *testing.T) {
				doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil)
				doc.Context = empty
				if err := tc.op(doc); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(doc.Context, tc.want) {
					t.Errorf("@context = %q, want %q", doc.Context, tc.want)
				}
			})
		}
	}
}

// Revoking appends cidContext for a publicKeyHex method too, as released documents
// have it. It defines revoked on a Multikey and a JsonWebKey only.
func TestRevokeVerificationMethod_PublishesCIDContext(t *testing.T) {
	doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil)

	if err := doc.RevokeVerificationMethod("#key-1", "keyCompromise", time.Time{}); err != nil {
		t.Fatalf("RevokeVerificationMethod: %v", err)
	}
	if !slices.Contains(doc.Context, cidContext) {
		t.Fatalf("expected %s in @context after revoke, got %v", cidContext, doc.Context)
	}
}

// A key retired for a soft reason may leak later. Revoking it again as
// keyCompromise is how its controller tells verifiers. A revoked
// time already past stays, whatever time that call gives (CID 1.0 §2.2).
func TestRevokeVerificationMethod_SoftReasonCanBecomeKeyCompromise(t *testing.T) {
	first := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
	for name, second := range map[string]time.Time{"later": first.AddDate(0, 5, 0), "earlier": first.AddDate(0, -1, 0)} {
		t.Run(name, func(t *testing.T) {
			doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil)
			if err := doc.RevokeVerificationMethod("#key-1", "superseded", first); err != nil {
				t.Fatalf("first revoke: %v", err)
			}
			if err := doc.RevokeVerificationMethod("#key-1", "keyCompromise", second); err != nil {
				t.Fatalf("revoke again as keyCompromise: %v", err)
			}

			vm := doc.FindVerificationMethod("#key-1")
			if vm.RevocationReason != "keyCompromise" {
				t.Fatalf("reason = %q, want keyCompromise", vm.RevocationReason)
			}
			if vm.Revoked == nil || !vm.Revoked.Equal(first) {
				t.Fatalf("revoked = %v, want the first revocation time %v", vm.Revoked, first)
			}
		})
	}
}

// A verifier refuses a keyCompromise key from its revoked time on, so a key
// whose revocation was planned ahead and that then leaks must not keep the
// planned time: it would verify until then.
func TestRevokeVerificationMethod_KeyCompromiseBringsARevocationForward(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	planned := now.Add(30 * 24 * time.Hour)
	leaked := now.Add(-time.Hour)
	for _, first := range []string{"superseded", "keyCompromise"} {
		t.Run(first, func(t *testing.T) {
			doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil)
			if err := doc.RevokeVerificationMethod("#key-1", first, planned); err != nil {
				t.Fatalf("planned revoke: %v", err)
			}
			if err := doc.RevokeVerificationMethod("#key-1", "keyCompromise", leaked); err != nil {
				t.Fatalf("revoke as keyCompromise: %v", err)
			}
			vm := doc.FindVerificationMethod("#key-1")
			if vm.RevocationReason != "keyCompromise" || !vm.Revoked.Equal(leaked) {
				t.Fatalf("revoked %v as %q, want %v as keyCompromise", vm.Revoked, vm.RevocationReason, leaked)
			}
		})
	}
	t.Run("never put off", func(t *testing.T) {
		doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil)
		if err := doc.RevokeVerificationMethod("#key-1", "superseded", planned); err != nil {
			t.Fatalf("planned revoke: %v", err)
		}
		if err := doc.RevokeVerificationMethod("#key-1", "keyCompromise", planned.Add(time.Hour)); err != nil {
			t.Fatalf("revoke as keyCompromise: %v", err)
		}
		if vm := doc.FindVerificationMethod("#key-1"); !vm.Revoked.Equal(planned) {
			t.Fatalf("revoked = %v, want the planned time %v", vm.Revoked, planned)
		}
	})
	t.Run("the zero time is now", func(t *testing.T) {
		doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil)
		if err := doc.RevokeVerificationMethod("#key-1", "superseded", planned); err != nil {
			t.Fatalf("planned revoke: %v", err)
		}
		if err := doc.RevokeVerificationMethod("#key-1", "keyCompromise", time.Time{}); err != nil {
			t.Fatalf("revoke as keyCompromise: %v", err)
		}
		if vm := doc.FindVerificationMethod("#key-1"); vm.Revoked.After(time.Now()) {
			t.Fatalf("revoked = %v, still ahead: the leaked key verifies until then", vm.Revoked)
		}
	})
}

func TestRevokeVerificationMethod_SecondRevokeOtherwiseRefused(t *testing.T) {
	cases := []struct {
		name          string
		first, second string
	}{
		{"keyCompromise again", "keyCompromise", "keyCompromise"},
		{"keyCompromise softened", "keyCompromise", "superseded"},
		{"soft to soft", "superseded", "cessationOfOperation"},
		{"same soft reason", "superseded", "superseded"},
		{"another spelling of keyCompromise", "superseded", "KeyCompromise"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil)
			first := time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)
			if err := doc.RevokeVerificationMethod("#key-1", tc.first, first); err != nil {
				t.Fatalf("first revoke: %v", err)
			}

			err := doc.RevokeVerificationMethod("#key-1", tc.second, time.Time{})
			if !errors.Is(err, ErrAlreadyRevoked) {
				t.Fatalf("err = %v, want ErrAlreadyRevoked", err)
			}
			vm := doc.FindVerificationMethod("#key-1")
			if vm.RevocationReason != tc.first || !vm.Revoked.Equal(first) {
				t.Fatalf("method changed on a refused revoke: %q at %v", vm.RevocationReason, vm.Revoked)
			}
		})
	}
}

// A revoked method cannot be rotated, whatever the reason given, and the refusal
// can be told apart from other validation errors.
func TestRotateVerificationMethod_RevokedIsRefusedWithErrAlreadyRevoked(t *testing.T) {
	doc := GenerateDIDDocument("0x02aa", testDID, "", testIssuer, DIDTypePeople, nil)
	if err := doc.RevokeVerificationMethod("#key-1", "superseded", time.Time{}); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	_, err := doc.RotateVerificationMethod("#key-1", VerificationMethod{PublicKeyHex: "0x04"}, "keyCompromise", time.Time{})
	if !errors.Is(err, ErrAlreadyRevoked) {
		t.Fatalf("err = %v, want ErrAlreadyRevoked", err)
	}
	if len(doc.VerificationMethod) != 1 {
		t.Fatalf("a refused rotation added a method: %d methods", len(doc.VerificationMethod))
	}
}

// A 65-byte key whose x is in [p, 2^256) is not a point (SEC 1 v2.0 §2.3.6):
// it is compared as hex, not passed to CompressPubkey, which panics on it.
func TestNormalizeSecp256k1Hex_CoordinateOutsideTheField(t *testing.T) {
	p := crypto.S256().Params().P
	var x, y *big.Int
	for i := int64(1); y == nil; i++ {
		x = big.NewInt(i)
		rhs := new(big.Int).Exp(x, big.NewInt(3), p)
		rhs.Add(rhs, big.NewInt(7)).Mod(rhs, p)
		y = new(big.Int).ModSqrt(rhs, p)
	}
	h := "04" + hex.EncodeToString(new(big.Int).Add(x, p).FillBytes(make([]byte, 32))) + hex.EncodeToString(y.FillBytes(make([]byte, 32)))
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic: %v", r)
		}
	}()
	if got := keyOf(VerificationMethod{PublicKeyHex: h}); got != (keyID{"publicKeyHex", h}) {
		t.Fatalf("keyOf = %q, want the hex as given", got)
	}
}

// A revoked key cannot come back in another form, and a valid key cannot get a
// revoked form.
func TestAddVerificationMethod_RefusesAnotherStateForAKey(t *testing.T) {
	cases := map[string]struct {
		doc *DIDDocument
		vm  VerificationMethod
	}{
		"revoked key in another form": {docWith(revoked(hexVM("#key-1", kHex), "superseded", t1)), jsonWebKeyVM("#key-3", kJWK())},
		"revoked form of a valid key": {docWith(hexVM("#key-1", kHex)), revoked(jsonWebKeyVM("#key-3", kJWK()), "superseded", t1)},
		"time alone on a valid key":   {docWith(hexVM("#key-1", kHex)), VerificationMethod{PublicKeyJwk: kJWK(), Revoked: &t1}},
		"reason alone on a valid key": {docWith(hexVM("#key-1", kHex)), VerificationMethod{PublicKeyJwk: kJWK(), RevocationReason: "superseded"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := wantRefused(t, tc.doc, func() error {
				_, err := tc.doc.AddVerificationMethod(tc.vm, bothPurposes)
				return err
			})
			if !strings.Contains(err.Error(), keysDID+"#key-1") || errors.Is(err, ErrAlreadyRevoked) {
				t.Errorf("error %q: want one that names #key-1 and does not wrap ErrAlreadyRevoked", err)
			}
		})
	}

	t.Run("a new key that carries a revocation", func(t *testing.T) {
		doc := docWith(hexVM("#key-1", kHex))
		if _, err := doc.AddVerificationMethod(revoked(hexVM("#key-2", otherHex), "superseded", t1), nil); err != nil {
			t.Errorf("accepted before, now %v", err)
		}
	})
}

// A purpose list can name an id no method has. A method published under that id
// would get the purpose, so the call must ask for it.
func TestAddVerificationMethod_UnderAnIDAPurposeListNames(t *testing.T) {
	auth, assert := []VerificationPurpose{PurposeAuthentication}, []VerificationPurpose{PurposeAssertionMethod}
	cases := map[string]struct {
		named   []VerificationPurpose
		asked   []VerificationPurpose
		refused string
	}{
		"authentication, none asked":            {auth, nil, "authentication"},
		"authentication, assertionMethod asked": {auth, assert, "authentication"},
		"authentication, asked":                 {auth, auth, ""},
		"authentication, both asked":            {auth, bothPurposes, ""},
		"assertionMethod, none asked":           {assert, nil, "assertionMethod"},
		"assertionMethod, asked":                {assert, assert, ""},
		"both, none asked":                      {bothPurposes, nil, "authentication"},
		"both, authentication asked":            {bothPurposes, auth, "assertionMethod"},
		"both, both asked":                      {bothPurposes, bothPurposes, ""},
	}
	add := func(id string) func(*DIDDocument, []VerificationPurpose) error {
		return func(doc *DIDDocument, asked []VerificationPurpose) error {
			_, err := doc.AddVerificationMethod(VerificationMethod{Id: id, PublicKeyHex: otherHex}, asked)
			return err
		}
	}
	calls := map[string]func(*DIDDocument, []VerificationPurpose) error{
		"assigned id": add(""),
		"given id":    add("#key-2"),
		// Rotate asks for the purposes of the old key.
		"rotate": func(doc *DIDDocument, _ []VerificationPurpose) error {
			_, err := doc.RotateVerificationMethod("#key-1", VerificationMethod{PublicKeyHex: otherHex}, "", t1)
			return err
		},
	}
	// refs is #key-1 when the call asks for p, then #key-2 when the list names it.
	refs := func(p VerificationPurpose, asked, named []VerificationPurpose, key2 string) []string {
		var out []string
		if slices.Contains(asked, p) {
			out = append(out, keysDID+"#key-1")
		}
		if slices.Contains(named, p) {
			out = append(out, key2)
		}
		return out
	}
	for name, tc := range cases {
		for callName, call := range calls {
			for _, key2 := range []string{"#key-2", keysDID + "#key-2"} {
				t.Run(name+"/"+callName+"/"+key2, func(t *testing.T) {
					doc := docWith(hexVM("#key-1", kHex))
					doc.Authentication = refs(PurposeAuthentication, tc.asked, tc.named, key2)
					doc.AssertionMethod = refs(PurposeAssertionMethod, tc.asked, tc.named, key2)

					if tc.refused != "" {
						err := wantRefused(t, doc, func() error { return call(doc, tc.asked) })
						if !strings.HasPrefix(err.Error(), tc.refused+" already names ") || !strings.Contains(err.Error(), keysDID+"#key-2") {
							t.Errorf("error %q: want one that says %s names #key-2", err, tc.refused)
						}
						return
					}
					if err := call(doc, tc.asked); err != nil {
						t.Fatal(err)
					}
					if err := doc.Validate(); err != nil {
						t.Error(err)
					}
					for p, got := range map[VerificationPurpose][]string{
						PurposeAuthentication: doc.Authentication, PurposeAssertionMethod: doc.AssertionMethod,
					} {
						if want := refs(p, tc.asked, tc.asked, keysDID+"#key-2"); !slices.Equal(got, want) {
							t.Errorf("%s = %v, want %v", p, got, want)
						}
					}
				})
			}
		}
	}

	t.Run("another id", func(t *testing.T) {
		doc := docWith(hexVM("#key-1", kHex))
		doc.Authentication = append(doc.Authentication, "#key-2")
		if _, err := doc.AddVerificationMethod(hexVM("#key-3", otherHex), nil); err != nil {
			t.Error(err)
		}
	})
}
