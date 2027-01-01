package signerkey

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didmemo"
	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
)

// The key that verified a signature naming no kid is tried first for the next
// such signature of the same DID in one verification (one didmemo.Table, as a
// presentation shares across its credentials), so N credentials signed by the
// last of 16 keys cost 16 + (N-1) signature checks, not 16·N. A resolver
// without a Table keeps the full trial for each signature.
func TestUnnamedKey_KeyThatVerifiedIsTriedFirst(t *testing.T) {
	const did = "did:example:many-keys"
	signer, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var vms []verificationmethod.VerificationMethodEntry
	for i := 1; i < 16; i++ {
		k, err := ethcrypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		vms = append(vms, verificationmethod.NewSecp256k1VM(did, fmt.Sprintf("other-%d", i), hex.EncodeToString(ethcrypto.CompressPubkey(&k.PublicKey))))
	}
	vms = append(vms, verificationmethod.NewSecp256k1VM(did, "signer", hex.EncodeToString(ethcrypto.CompressPubkey(&signer.PublicKey))))
	doc := verificationmethod.NewDIDDocument(did, vms...)

	claims := map[string]interface{}{"iss": did, "vc": map[string]interface{}{"issuer": did}}
	signed := Signed{Format: "JwtProof2020", Claims: claims, Registered: claims, Purpose: AssertionMethod}
	checks := 0
	check := func(pub *ecdsa.PublicKey, _ string) error {
		checks++
		if !eckey.SamePublicKey(pub, &signer.PublicKey) {
			return errors.New("signature does not verify")
		}
		return nil
	}
	verifyN := func(resolver verificationmethod.ResolverProvider, n int) int {
		checks = 0
		for i := 0; i < n; i++ {
			if err := Verify(context.Background(), resolver, signed, check); err != nil {
				t.Fatalf("signature %d: %v", i, err)
			}
		}
		return checks
	}

	if got := verifyN((&didmemo.Table{}).Wrap(verificationmethod.NewStaticResolver(doc)), 3); got != 16+2 {
		t.Fatalf("one Table, 3 signatures: %d checks, want 18", got)
	}
	if got := verifyN(verificationmethod.NewStaticResolver(doc), 3); got != 3*16 {
		t.Fatalf("no Table, 3 signatures: %d checks, want 48", got)
	}
}

// A Table only remembers a key taken from the document it holds for that DID,
// so the key it gives is always listed; the guard against one that is not is
// defensive. Should a Table hold one, it is not tried: it would spend one of
// the 16 tries on a key that cannot verify, and a signer whose key is the 16th
// listed would be refused.
func TestUnnamedKey_RememberedKeyNotListedIsNotTried(t *testing.T) {
	const did = "did:example:many-keys"
	signer, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var vms []verificationmethod.VerificationMethodEntry
	for i := 1; i < 16; i++ {
		k, err := ethcrypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		vms = append(vms, verificationmethod.NewSecp256k1VM(did, fmt.Sprintf("other-%d", i), hex.EncodeToString(ethcrypto.CompressPubkey(&k.PublicKey))))
	}
	vms = append(vms, verificationmethod.NewSecp256k1VM(did, "signer", hex.EncodeToString(ethcrypto.CompressPubkey(&signer.PublicKey))))
	doc := verificationmethod.NewDIDDocument(did, vms...)

	table := &didmemo.Table{}
	table.RememberKey(did, AssertionMethod.String(), did+"#rotated-out")
	claims := map[string]interface{}{"iss": did, "vc": map[string]interface{}{"issuer": did}}
	signed := Signed{Format: "JwtProof2020", Claims: claims, Registered: claims, Purpose: AssertionMethod}
	checks := 0
	check := func(pub *ecdsa.PublicKey, _ string) error {
		checks++
		if !eckey.SamePublicKey(pub, &signer.PublicKey) {
			return errors.New("signature does not verify")
		}
		return nil
	}
	if err := Verify(context.Background(), table.Wrap(verificationmethod.NewStaticResolver(doc)), signed, check); err != nil {
		t.Fatalf("signer is the 16th listed key: %v", err)
	}
	if checks != 16 {
		t.Fatalf("%d signature checks, want 16", checks)
	}
}

// A signature naming no kid is refused with a cause the caller can test: a
// DID listing no key under the purpose wraps verificationmethod.ErrMethodNotFound,
// and when every listed key fails, each key's own failure stays reachable
// through errors.Is.
func TestUnnamedKey_RefusalCarriesItsCause(t *testing.T) {
	const did = "did:example:unnamed"
	k1, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]interface{}{"iss": did, "vc": map[string]interface{}{"issuer": did}}
	signed := Signed{Format: "JwtProof2020", Claims: claims, Registered: claims, Purpose: AssertionMethod}
	err1, err2 := errors.New("key 1 refused"), errors.New("key 2 refused")
	check := func(pub *ecdsa.PublicKey, _ string) error {
		if eckey.SamePublicKey(pub, &k1.PublicKey) {
			return err1
		}
		return err2
	}
	vm1 := verificationmethod.NewSecp256k1VM(did, "k1", hex.EncodeToString(ethcrypto.CompressPubkey(&k1.PublicKey)))
	vm2 := verificationmethod.NewSecp256k1VM(did, "k2", hex.EncodeToString(ethcrypto.CompressPubkey(&k2.PublicKey)))

	noAssertion := &verificationmethod.DIDDocument{
		ID:                 did,
		VerificationMethod: []verificationmethod.VerificationMethodEntry{vm1},
		Authentication:     []string{vm1.ID},
	}
	err = Verify(context.Background(), verificationmethod.NewStaticResolver(noAssertion), signed, check)
	if !errors.Is(err, verificationmethod.ErrMethodNotFound) {
		t.Fatalf("no assertionMethod key: err = %v, want verificationmethod.ErrMethodNotFound", err)
	}

	err = Verify(context.Background(), verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(did, vm1, vm2)), signed, check)
	if !errors.Is(err, err1) || !errors.Is(err, err2) {
		t.Fatalf("two keys, both refused: err = %v, want both causes reachable", err)
	}
}

// A signer listing more than 16 keys is refused before any of them is tried,
// so a document of thousands of keys costs no signature check.
func TestUnnamedKey_TooManyKeysRefusedBeforeAnyCheck(t *testing.T) {
	const did = "did:example:seventeen-keys"
	var vms []verificationmethod.VerificationMethodEntry
	for i := 1; i <= 17; i++ {
		k, err := ethcrypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		vms = append(vms, verificationmethod.NewSecp256k1VM(did, fmt.Sprintf("key-%d", i), hex.EncodeToString(ethcrypto.CompressPubkey(&k.PublicKey))))
	}
	claims := map[string]interface{}{"iss": did, "vc": map[string]interface{}{"issuer": did}}
	signed := Signed{Format: "JwtProof2020", Claims: claims, Registered: claims, Purpose: AssertionMethod}
	checks := 0
	check := func(*ecdsa.PublicKey, string) error { checks++; return nil }
	err := Verify(context.Background(), verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(did, vms...)), signed, check)
	if !errors.Is(err, ErrTooManyKeyTries) || checks != 0 {
		t.Fatalf("17 keys: err = %v after %d checks, want ErrTooManyKeyTries before any", err, checks)
	}
}

// A document may list one public key under several ids and mark one revoked. The
// signature names none of them, so the order of the list does not decide: an id
// in force verifies it, and with none in force the revocation is the answer.
// Another key in force beside the revoked one changes nothing. Finding the other
// id costs no signature check, so the budget goes no faster than for one id.
func TestUnnamedKey_RevokedIDBesideOneInForce(t *testing.T) {
	const did = "did:example:two-ids"
	signer, other := newKey(t), newKey(t)
	past := time.Now().Add(-time.Hour)
	entry := func(id string, k *ecdsa.PrivateKey, revoked bool) verificationmethod.VerificationMethodEntry {
		vm := verificationmethod.NewSecp256k1VM(did, id, hex.EncodeToString(ethcrypto.CompressPubkey(&k.PublicKey)))
		if revoked {
			vm.Revoked, vm.RevocationReason = &past, "superseded"
		}
		return vm
	}
	claims := map[string]interface{}{"iss": did, "vc": map[string]interface{}{"issuer": did}}
	signed := Signed{Format: "JwtProof2020", Claims: claims, Registered: claims, Purpose: AssertionMethod}
	checks := 0
	check := func(pub *ecdsa.PublicKey, _ string) error {
		checks++
		if !eckey.SamePublicKey(pub, &signer.PublicKey) {
			return errors.New("signature does not verify")
		}
		return nil
	}
	revoked, inForce, stranger := entry("old", signer, true), entry("new", signer, false), entry("other", other, false)
	for name, c := range map[string]struct {
		vms      []verificationmethod.VerificationMethodEntry
		verifies bool
	}{
		"revoked first":             {[]verificationmethod.VerificationMethodEntry{revoked, inForce}, true},
		"revoked last":              {[]verificationmethod.VerificationMethodEntry{inForce, revoked}, true},
		"revoked alone":             {[]verificationmethod.VerificationMethodEntry{revoked}, false},
		"revoked, another in force": {[]verificationmethod.VerificationMethodEntry{revoked, stranger}, false},
	} {
		// Two signatures over one Table: the second starts from what the first
		// remembered.
		resolver := (&didmemo.Table{}).Wrap(verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(did, c.vms...)))
		for i := 0; i < 2; i++ {
			checks = 0
			err := Verify(context.Background(), resolver, signed, check)
			if checks != 1 {
				t.Errorf("%s, signature %d: %d signature checks, want 1", name, i, checks)
			}
			if c.verifies && err != nil || !c.verifies && !errors.Is(err, verificationmethod.ErrKeyRevoked) {
				t.Errorf("%s, signature %d: err = %v, want it to verify: %v", name, i, err, c.verifies)
			}
		}
	}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}
