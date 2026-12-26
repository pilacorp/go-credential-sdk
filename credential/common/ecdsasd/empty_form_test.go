package ecdsasd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/nquads"
)

// A derived proof over a revealed document with no statement commits to
// nothing: the base signature over the digest of an empty mandatory set fits
// every such document. verifyDerivedProof refuses it before checking the
// signature.
func TestVerifyDerivedProof_RefusesAnEmptyRevealedForm(t *testing.T) {
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	eph, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ephPub := append([]byte{0x80, 0x24}, elliptic.MarshalCompressed(elliptic.P256(), eph.X, eph.Y)...)
	cfg := map[string]interface{}{
		"@context":           []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":               "DataIntegrityProof",
		"cryptosuite":        "ecdsa-sd-2023",
		"created":            "2026-01-01T00:00:00Z",
		"verificationMethod": "did:example:issuer#key-1",
		"proofPurpose":       "assertionMethod",
	}
	proofHash, err := hashProofConfig(cfg, processor.JSONLDOptions{})
	if err != nil {
		t.Fatal(err)
	}
	mandatoryHash := sha256.Sum256(nil)
	toSign := append(append(append([]byte{}, proofHash...), ephPub...), mandatoryHash[:]...)
	digest := sha256.Sum256(toSign)
	r, s, err := ecdsa.Sign(rand.Reader, issuer, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	proofValue, err := serializeDisclosureProofValue(&specDerivedProof{
		BaseSignature: sig, PublicKey: ephPub, Signatures: [][]byte{},
		LabelMap: map[string]string{}, MandatoryIndexes: []int{},
	})
	if err != nil {
		t.Fatal(err)
	}

	noStatements := func() ([]string, error) { return nil, nil }
	err = verifyDerivedProof(noStatements, cfg, proofValue, &issuer.PublicKey, processor.JSONLDOptions{})
	if !errors.Is(err, nquads.ErrEmpty) {
		t.Fatalf("err = %v, want nquads.ErrEmpty", err)
	}
}
