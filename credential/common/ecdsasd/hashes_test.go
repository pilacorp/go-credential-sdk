package ecdsasd

import (
	"crypto/elliptic"
	"crypto/sha256"
	"fmt"
	"math/big"
	"strings"
	"testing"

	commoncrypto "github.com/pilacorp/go-credential-sdk/credential/common/crypto"
)

const testProofContext = "https://w3id.org/security/data-integrity/v2"

// testProofConfig returns a complete proof configuration: the proof options
// plus the securing document's @context, as CreateBaseProof expects it.
func testProofConfig(context interface{}) map[string]interface{} {
	return map[string]interface{}{
		"@context":           context,
		"type":               "DataIntegrityProof",
		"cryptosuite":        Cryptosuite,
		"created":            "2024-01-01T00:00:00Z",
		"verificationMethod": "did:example:issuer#key-1",
		"proofPurpose":       "assertionMethod",
	}
}

// TestHashProofConfig_RejectsConfigThatCanonicalizesToNothing is a regression
// test. hashProofConfig used to canonicalize through the string-coercing
// CanonicalizeDocument, which returns an empty N-Quads set with no error when
// the @context does not define the proof terms. It then hashed sha256(""),
// leaving proofPurpose, verificationMethod, created and cryptosuite entirely
// unbound from the signature: an attacker could rewrite them and the proof
// still verified. Canonicalize fails instead.
func TestHashProofConfig_RejectsConfigThatCanonicalizesToNothing(t *testing.T) {
	emptyHash := sha256.Sum256(nil)

	for _, tc := range []struct {
		name    string
		context interface{}
	}{
		{"no context", nil},
		{"context defining unrelated terms", map[string]interface{}{"name": "https://schema.org/name"}},
		{"context defining nothing", map[string]interface{}{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testProofConfig(tc.context)
			if tc.context == nil {
				delete(cfg, "@context")
			}

			got, err := hashProofConfig(cfg)
			if err == nil {
				t.Fatalf("expected an error, got hash %x", got)
			}
			if !strings.Contains(err.Error(), "hash proof config") {
				t.Fatalf("error = %q, want it wrapped by hashProofConfig", err)
			}
			if got != nil {
				t.Fatalf("expected no hash alongside the error, got %x", got)
			}
			if len(got) == len(emptyHash) && [32]byte(got) == emptyHash {
				t.Fatal("hashProofConfig returned sha256(\"\")")
			}
		})
	}
}

// TestHashProofConfig_BindsEveryProofOption: changing any option in the config
// must change the hash, or that option is not covered by the signature.
func TestHashProofConfig_BindsEveryProofOption(t *testing.T) {
	base, err := hashProofConfig(testProofConfig(testProofContext))
	if err != nil {
		t.Fatalf("hashProofConfig: %v", err)
	}

	for field, tampered := range map[string]string{
		"proofPurpose":       "authentication",
		"verificationMethod": "did:evil:attacker#key-9",
		"created":            "2030-06-06T00:00:00Z",
	} {
		t.Run(field, func(t *testing.T) {
			cfg := testProofConfig(testProofContext)
			cfg[field] = tampered
			got, err := hashProofConfig(cfg)
			if err != nil {
				t.Fatalf("hashProofConfig: %v", err)
			}
			if string(got) == string(base) {
				t.Fatalf("changing %q did not change the proof hash; it is not bound to the signature", field)
			}
		})
	}
}

// TestHashProofConfig_DoesNotMutateCaller: hashing must leave the caller's
// configuration and its nested @context untouched.
func TestHashProofConfig_DoesNotMutateCaller(t *testing.T) {
	nested := map[string]interface{}{"@vocab": "https://example.org/v#"}
	cfg := testProofConfig([]interface{}{testProofContext, nested})
	before := fmt.Sprint(cfg)

	if _, err := hashProofConfig(cfg); err != nil {
		t.Fatalf("hashProofConfig: %v", err)
	}

	if got := fmt.Sprint(cfg); got != before {
		t.Errorf("proof config was mutated\n got: %s\nwant: %s", got, before)
	}
	if _, ok := nested["@vocab"]; !ok || len(nested) != 1 {
		t.Errorf("nested @context object was mutated: %v", nested)
	}
}

// TestEphemeralKey_SignStatementLowS asserts the per-statement ecdsa-sd-2023
// signatures are low-S normalized, matching the issuer-side P256Provider.
func TestEphemeralKey_SignStatementLowS(t *testing.T) {
	eph, err := newEphemeralKey()
	if err != nil {
		t.Fatal(err)
	}
	half := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	for i := 0; i < 500; i++ {
		stmt := fmt.Sprintf("<urn:s%d> <urn:p> \"o\" .", i)
		sig, err := eph.signStatement(stmt)
		if err != nil {
			t.Fatal(err)
		}
		if len(sig) != 64 {
			t.Fatalf("sig len = %d, want 64", len(sig))
		}
		s := new(big.Int).SetBytes(sig[32:])
		if s.Cmp(half) > 0 {
			t.Fatalf("iteration %d: high-S statement signature: s=%x", i, s)
		}
		digest := sha256.Sum256([]byte(stmt))
		if !commoncrypto.VerifyP256(&eph.priv.PublicKey, digest[:], sig) {
			t.Fatalf("iteration %d: signature does not verify", i)
		}
	}
}

// TestVerifyP256_AcceptsHighS locks in lenient verification for the
// ecdsa-sd-2023 verify path (FIPS 186-5 §6.4.2 accepts any s in [1, n-1]).
func TestVerifyP256_AcceptsHighS(t *testing.T) {
	eph, err := newEphemeralKey()
	if err != nil {
		t.Fatal(err)
	}
	stmt := "<urn:s> <urn:p> \"o\" ."
	sig, err := eph.signStatement(stmt)
	if err != nil {
		t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	s := new(big.Int).SetBytes(sig[32:])
	highS := new(big.Int).Sub(n, s)
	flipped := make([]byte, 64)
	copy(flipped[:32], sig[:32])
	highS.FillBytes(flipped[32:])

	digest := sha256.Sum256([]byte(stmt))
	pub := &eph.priv.PublicKey
	if !commoncrypto.VerifyP256(pub, digest[:], flipped) {
		t.Fatal("VerifyP256 must accept high-S signatures")
	}
	if !commoncrypto.VerifyECDSA(pub, digest[:], flipped) {
		t.Fatal("VerifyECDSA must accept high-S signatures")
	}
}

type highSSigner struct{}

// Sign returns r = 1, s = n-1: the highest s there is, as a Vault or KMS signer
// that does not normalize may.
func (highSSigner) Sign([]byte) ([]byte, error) {
	sig := make([]byte, 64)
	sig[31] = 1
	new(big.Int).Sub(elliptic.P256().Params().N, big.NewInt(1)).FillBytes(sig[32:])
	return sig, nil
}

// #99 item 14: the base signature is written low-S whatever the signer hands
// back, so a credential has one base proof and one Hash().
func TestCreateBaseProof_WritesLowSBaseSignature(t *testing.T) {
	cred := w3cCred(t)
	pv, err := createBaseProof(cred, w3cProofConfig(w3cLoadExpected(t), cred["@context"]), []string{"/issuer"}, highSSigner{}, nil)
	if err != nil {
		t.Fatalf("createBaseProof: %v", err)
	}
	base, err := parseBaseProofValue(pv)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if s := new(big.Int).SetBytes(base.BaseSignature[32:]); s.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("base signature s = %s, want 1", s)
	}
}

// A base or derived proof value attached from outside the SDK carries its base
// signature low-S after LowSProofValue, and keeps every other component.
func TestLowSProofValue_FoldsBaseSignature(t *testing.T) {
	n := elliptic.P256().Params().N
	high := make([]byte, 64)
	high[31] = 1
	new(big.Int).Sub(n, big.NewInt(1)).FillBytes(high[32:])

	base, err := serializeBaseProofValue(&specBaseProof{
		BaseSignature: high, PublicKey: []byte{1}, HMACKey: []byte{2}, Signatures: [][]byte{{3}}, MandatoryPointers: []string{"/issuer"},
	})
	if err != nil {
		t.Fatal(err)
	}
	derived, err := serializeDisclosureProofValue(&specDerivedProof{
		BaseSignature: high, PublicKey: []byte{1}, Signatures: [][]byte{{3}}, LabelMap: map[string]string{}, MandatoryIndexes: []int{0},
	})
	if err != nil {
		t.Fatal(err)
	}

	bp, err := parseBaseProofValue(LowSProofValue(base))
	if err != nil {
		t.Fatal(err)
	}
	if s := new(big.Int).SetBytes(bp.BaseSignature[32:]); s.Cmp(big.NewInt(1)) != 0 || bp.MandatoryPointers[0] != "/issuer" {
		t.Fatalf("base: s = %s, pointers %v", s, bp.MandatoryPointers)
	}
	dp, err := parseDisclosureProofValue(LowSProofValue(derived))
	if err != nil {
		t.Fatal(err)
	}
	if s := new(big.Int).SetBytes(dp.BaseSignature[32:]); s.Cmp(big.NewInt(1)) != 0 || len(dp.MandatoryIndexes) != 1 {
		t.Fatalf("derived: s = %s, indexes %v", s, dp.MandatoryIndexes)
	}
	if got := LowSProofValue("not a proof value"); got != "not a proof value" {
		t.Fatalf("an unreadable value changed: %q", got)
	}
}
