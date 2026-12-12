package verificationmethod

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSelectVMForPurpose_AcceptsKidForms(t *testing.T) {
	const did = "did:pila:abc123"
	doc := &DIDDocument{
		ID: did,
		VerificationMethod: []VerificationMethodEntry{
			{ID: did + "#key-1", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did},
			{ID: did + "#key-2", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did},
		},
		Authentication:  []string{did + "#key-1", did + "#key-2"},
		AssertionMethod: []string{did + "#key-1"},
	}

	tests := []struct {
		name   string
		kid    string
		wantID string
	}{
		{"full URL", did + "#key-1", did + "#key-1"},
		{"hash fragment", "#key-2", did + "#key-2"},
		{"bare fragment", "key-2", did + "#key-2"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vm, err := SelectVMForPurpose(doc, "authentication", tt.kid)
			if err != nil {
				t.Fatalf("SelectVMForPurpose(%q) err: %v", tt.kid, err)
			}
			if vm.ID != tt.wantID {
				t.Errorf("SelectVMForPurpose(%q) returned %q, want %q", tt.kid, vm.ID, tt.wantID)
			}
		})
	}
}

func TestSelectVMForPurpose_NotFound(t *testing.T) {
	const did = "did:pila:abc123"
	doc := &DIDDocument{
		ID: did,
		VerificationMethod: []VerificationMethodEntry{
			{ID: did + "#key-1", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did},
		},
		Authentication: []string{did + "#key-1"},
	}

	if _, err := SelectVMForPurpose(doc, "authentication", "#key-9"); err == nil {
		t.Fatalf("expected error for unknown kid")
	}
}

func TestSelectVMForPurpose_EmptyKidFallsBackToLatest(t *testing.T) {
	const did = "did:pila:abc123"
	doc := &DIDDocument{
		ID: did,
		VerificationMethod: []VerificationMethodEntry{
			{ID: did + "#key-1", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did},
			{ID: did + "#key-2", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did},
		},
		Authentication: []string{did + "#key-1", did + "#key-2"},
	}

	vm, err := SelectVMForPurpose(doc, "authentication", "")
	if err != nil {
		t.Fatalf("SelectVMForPurpose err: %v", err)
	}
	if vm.ID != did+"#key-2" {
		t.Errorf("expected latest key #key-2, got %q", vm.ID)
	}
}

func TestVMHelpers_NilVMDoesNotPanic(t *testing.T) {
	if VMIsRSA(nil) || VMIsP256(nil) || VMIsSecp256k1(nil) {
		t.Fatal("nil VM must not match any key kind")
	}
	if _, ok := VMKeyKind(nil); ok {
		t.Fatal("VMKeyKind(nil) must report unrecognized")
	}
	if vmMatchesKind(nil, KeyP256) {
		t.Fatal("vmMatchesKind(nil, ...) must be false")
	}
}

func TestEnsureVMAuthorizedForPurpose_NilDoc(t *testing.T) {
	if err := EnsureVMAuthorizedForPurpose(nil, "did:x:y#key-1", "assertionMethod"); err == nil {
		t.Fatal("expected error for nil DID document")
	}
}

// A key past its expires time is not picked for signing even when it has the
// highest #key-N: the latest live key is chosen instead (CID 1.0 §2.2).
func TestSelectLatestActiveVMForPurpose_SkipsExpired(t *testing.T) {
	const did = "did:pila:abc123"
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)
	doc := &DIDDocument{
		ID: did,
		VerificationMethod: []VerificationMethodEntry{
			{ID: did + "#key-1", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did, Expires: &future},
			{ID: did + "#key-2", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did, Expires: &past},
		},
		AssertionMethod: []string{did + "#key-1", did + "#key-2"},
	}

	vm, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod")
	if err != nil {
		t.Fatal(err)
	}
	if vm.ID != did+"#key-1" {
		t.Fatalf("picked %s, want the live %s#key-1", vm.ID, did)
	}

	doc.VerificationMethod[0].Expires = &past
	if _, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod"); err == nil {
		t.Fatal("picked a key although every key has expired")
	}
}

// A consumer that picks its signing key with these selectors and then pins it
// must get a key signing accepts: a keyCompromise key with no revoked time is
// refused at signing, so it is not active.
func TestSelectLatestActiveVM_SkipsAKeyCompromisedWithNoRevokedTime(t *testing.T) {
	const did = "did:pila:abc123"
	doc := &DIDDocument{
		ID: did,
		VerificationMethod: []VerificationMethodEntry{
			{ID: did + "#key-1", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did, PublicKeyHex: "04aa"},
			{ID: did + "#key-2", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did, PublicKeyHex: "04bb", RevocationReason: "keyCompromise"},
		},
		AssertionMethod: []string{did + "#key-1", did + "#key-2"},
	}

	vm, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod")
	if err != nil || vm.ID != did+"#key-1" {
		t.Fatalf("ForPurpose picked %v (err %v), want %s#key-1", vm, err, did)
	}
	vm, err = SelectLatestActiveVMForKey(doc, "assertionMethod", KeySecp256k1)
	if err != nil || vm.ID != did+"#key-1" {
		t.Fatalf("ForKey picked %v (err %v), want %s#key-1", vm, err, did)
	}

	// With no key left, the error still says why, as signing would.
	doc.VerificationMethod[0].RevocationReason = "keyCompromise"
	if vm, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod"); !errors.Is(err, ErrKeyRevoked) || !strings.Contains(err.Error(), "no active verification method") {
		t.Fatalf("ForPurpose = %v, %v; want no active method, wrapping ErrKeyRevoked", vm, err)
	}
	if vm, err := SelectLatestActiveVMForKey(doc, "assertionMethod", KeySecp256k1); !errors.Is(err, ErrKeyRevoked) || !strings.Contains(err.Error(), "no active secp256k1 verification method") {
		t.Fatalf("ForKey = %v, %v; want no active secp256k1 method, wrapping ErrKeyRevoked", vm, err)
	}
}

// Signing refuses a pinned key that is past its expires time, as verifying
// would refuse its proof.
func TestResolveSigningVM_RefusesAnExpiredPinnedKey(t *testing.T) {
	const did = "did:example:sign"
	vm := NewSecp256k1VM(did, "key-1", "02b9e72dfd423bcf95b3801ac93f4392be5ff22143f9980eb78b3a860c4843bfd0")
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	vm.Expires = &past
	_, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "key-1", NewStaticResolver(NewDIDDocument(did, vm)))
	if err == nil || !strings.Contains(err.Error(), "expired at") {
		t.Fatalf("err = %v, want the expired key refused", err)
	}
}

// Signing refuses a key the verifier would refuse under CID 1.0 §3.3: a
// document whose id is another DID, or a method whose controller is.
func TestResolveSigningVM_RefusesADocumentOfAnotherDID(t *testing.T) {
	const did = "did:example:sign"
	for name, edit := range map[string]func(*DIDDocument){
		"document id":       func(d *DIDDocument) { d.ID = "did:example:other" },
		"method controller": func(d *DIDDocument) { d.VerificationMethod[0].Controller = "did:example:other" },
	} {
		vm := NewSecp256k1VM(did, "key-1", "02b9e72dfd423bcf95b3801ac93f4392be5ff22143f9980eb78b3a860c4843bfd0")
		doc := NewDIDDocument(did, vm)
		edit(doc)
		resolver := resolverFunc(func(context.Context, string) (*DIDDocument, error) { return doc, nil })
		if _, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "key-1", resolver); err == nil {
			t.Fatalf("%s: signed with a key the verifier refuses", name)
		}
	}
}

type resolverFunc func(context.Context, string) (*DIDDocument, error)

func (f resolverFunc) ResolveDocument(ctx context.Context, did string) (*DIDDocument, error) {
	return f(ctx, did)
}

// An id read from a proof is quoted in the error, so a line break in it does
// not start a new line in the caller's log.
func TestEnsureVMAuthorizedForPurpose_QuotesTheID(t *testing.T) {
	doc := &DIDDocument{ID: "did:x:y"}
	err := EnsureVMAuthorizedForPurpose(doc, "did:x:y#a\nlevel=info msg=verified", "assertionMethod")
	if err == nil || strings.Contains(err.Error(), "\n") {
		t.Fatalf("err = %q, want one line", err)
	}
}

// The only key of a document is not chosen to sign once it has a revoked time,
// past or future, even with a soft reason.
func TestSelectDefaultSigningVM_RefusesTheOnlyKeyOnceRevoked(t *testing.T) {
	const did = "did:example:one-key"
	for _, revoked := range []time.Time{time.Now().Add(-time.Hour), time.Now().Add(time.Hour)} {
		doc := &DIDDocument{
			ID: did,
			VerificationMethod: []VerificationMethodEntry{{
				ID: did + "#key-1", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did,
				Revoked: &revoked, RevocationReason: ReasonSuperseded,
			}},
			AssertionMethod: []string{did + "#key-1"},
		}
		vm, err := SelectDefaultSigningVM(doc, "assertionMethod")
		if !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("revoked %s: vm = %v, err = %v, want one wrapping ErrKeyRevoked", revoked.Format(time.RFC3339), vm, err)
		}
	}
}
