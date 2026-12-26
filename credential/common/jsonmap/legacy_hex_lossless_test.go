package jsonmap

import (
	"encoding/hex"
	"testing"

	gcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

func legacyHexVC(ctx []interface{}, cccd string) JSONMap {
	return JSONMap{
		"@context": ctx,
		"type":     []interface{}{"VerifiableCredential"},
		"issuer":   "did:nda:testnet:0xabc",
		"credentialSubject": map[string]interface{}{
			"id":   "did:nda:testnet:0xdef",
			"cccd": cccd,
		},
	}
}

// A claim the signature does not cover must fail verification.
func TestVerifyECDSA_LegacyHex_RejectsUndefinedTerm(t *testing.T) {
	key, err := gcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	v1 := []interface{}{"https://www.w3.org/2018/credentials/v1"}

	signed := legacyHexVC(v1, "001200000001")
	body, err := signed.ToMap()
	if err != nil {
		t.Fatal(err)
	}
	canon, err := processor.CanonicalizeDocument(body) // the old, lossy bytes
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := processor.ComputeDigest(canon)
	sig, err := gcrypto.Sign(digest, key)
	if err != nil {
		t.Fatal(err)
	}
	proof := &dto.Proof{Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019", ProofValue: hex.EncodeToString(sig)}

	tampered := legacyHexVC(v1, "999999999999")
	ok, err := tampered.verifyECDSA(&key.PublicKey, proof, new(digestCache))
	if ok || err == nil {
		t.Fatalf("expected an error for a claim the signature does not cover, got ok=%v err=%v", ok, err)
	}
}

// Fully defined terms (v2 + examples/v2) still verify.
func TestVerifyECDSA_LegacyHex_DefinedTermsStillVerify(t *testing.T) {
	key, err := gcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ctx := []interface{}{
		"https://www.w3.org/ns/credentials/v2",
		"https://www.w3.org/ns/credentials/examples/v2",
	}

	signed := legacyHexVC(ctx, "001200000001")
	digest, err := signed.LegacyHexCanonicalize()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := gcrypto.Sign(digest, key)
	if err != nil {
		t.Fatal(err)
	}
	proof := &dto.Proof{Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019", ProofValue: hex.EncodeToString(sig)}

	if ok, err := signed.verifyECDSA(&key.PublicKey, proof, new(digestCache)); err != nil || !ok {
		t.Fatalf("expected the untouched credential to verify, got ok=%v err=%v", ok, err)
	}
	tampered := legacyHexVC(ctx, "999999999999")
	if ok, _ := tampered.verifyECDSA(&key.PublicKey, proof, new(digestCache)); ok {
		t.Fatal("expected an edited claim to fail verification")
	}
}
