package vc_test

import (
	"errors"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// VC Data Integrity 1.0 §2.1: expires "specifies when the proof expires". A
// proof at or past it is refused as a JWT past its exp is, with the same
// leeway, by whatever checks the proof.
func TestVerify_DataIntegrityProofExpires(t *testing.T) {
	did, priv, resolver := customProofDIDs(t)
	var proof *dto.Proof // the last one signed
	signedUntil := func(t *testing.T, expires time.Time) *vc.JSONCredential {
		t.Helper()
		cred := customProofCredential(t, did)
		proof = &dto.Proof{
			Type:               "DataIntegrityProof",
			Cryptosuite:        "ecdsa-rdfc-2019",
			Created:            "2026-01-01T00:00:00Z",
			Expires:            expires.UTC().Format(time.RFC3339),
			VerificationMethod: did + "#key-1",
			ProofPurpose:       "assertionMethod",
		}
		if err := signJSONCredential(t, cred, priv, proof); err != nil {
			t.Fatalf("sign: %v", err)
		}
		return cred
	}

	if err := signedUntil(t, time.Now().Add(time.Hour)).Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("a proof that has not expired was refused: %v", err)
	}
	expired := signedUntil(t, time.Now().Add(-30*time.Second))
	if err := expired.Verify(vc.WithResolver(resolver)); !errors.Is(err, jwt.ErrExpired) {
		t.Errorf("Verify: err = %v, want jwt.ErrExpired", err)
	}
	if err := expired.Verify(vc.WithResolver(resolver), vc.WithLeeway(time.Minute)); err != nil {
		t.Errorf("Verify with a leeway over the overrun: %v", err)
	}
	raw, err := expired.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vc.ParseJSONCredential(raw, vc.WithCheckExpiration()); err != nil {
		t.Errorf("WithCheckExpiration reads the document's dates, not the proof's, and refused it: %v", err)
	}

	// AddCustomProof with WithVerifyProof attaches nothing Verify would refuse.
	if err := customProofCredential(t, did).AddCustomProof(proof, vc.WithVerifyProof(), vc.WithResolver(resolver)); !errors.Is(err, jwt.ErrExpired) {
		t.Errorf("AddCustomProof of an expired proof: err = %v, want jwt.ErrExpired", err)
	}
	inExtra := *proof
	inExtra.Expires, inExtra.Extra = "", map[string]interface{}{"expires": proof.Expires}
	if err := customProofCredential(t, did).AddCustomProof(&inExtra, vc.WithVerifyProof(), vc.WithResolver(resolver)); !errors.Is(err, jwt.ErrExpired) {
		t.Errorf("AddCustomProof of an expired proof with expires in Extra: err = %v, want jwt.ErrExpired", err)
	}
	// Written to JSON, the field wins over the same name in Extra.
	inBoth := *proof
	inBoth.Extra = map[string]interface{}{"expires": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	if err := customProofCredential(t, did).AddCustomProof(&inBoth, vc.WithVerifyProof(), vc.WithResolver(resolver)); !errors.Is(err, jwt.ErrExpired) {
		t.Errorf("AddCustomProof of an expired proof with a later expires in Extra: err = %v, want jwt.ErrExpired", err)
	}
	if err := customProofCredential(t, did).AddCustomProof(proof, vc.WithVerifyProof(), vc.WithResolver(resolver), vc.WithLeeway(time.Minute)); err != nil {
		t.Errorf("AddCustomProof with a leeway over the overrun: %v", err)
	}
	if err := customProofCredential(t, did).AddCustomProof(proof); err != nil {
		t.Errorf("AddCustomProof without WithVerifyProof checks no proof, and refused one: %v", err)
	}
}
