package vp_test

import (
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// VC Data Integrity 1.0 §2.1: expires "specifies when the proof expires", on a
// presentation as on a credential.
func TestVerify_DataIntegrityProofExpires(t *testing.T) {
	did, priv, resolver := customProofHolder(t)
	const domain = "verifier.example"
	var proof *dto.Proof // the last one signed
	signedUntil := func(t *testing.T, expires time.Time) *vp.JSONPresentation {
		t.Helper()
		pres := customProofPresentation(t, did)
		proof = &dto.Proof{
			Type:               "DataIntegrityProof",
			Cryptosuite:        "ecdsa-rdfc-2019",
			Created:            "2026-01-01T00:00:00Z",
			Expires:            expires.UTC().Format(time.RFC3339),
			VerificationMethod: did + "#key-1",
			ProofPurpose:       "authentication",
			Domain:             dto.StringOrStrings{domain},
		}
		docHash, err := pres.GetSigningInput()
		if err != nil {
			t.Fatal(err)
		}
		digest, err := pres.CreateProofSigning(docHash, proof)
		if err != nil {
			t.Fatal(err)
		}
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		proof.ProofValue = vmpkg.EncodeMultibaseKey(sig)
		if err := pres.AddCustomProof(proof); err != nil {
			t.Fatal(err)
		}
		return pres
	}

	if err := signedUntil(t, time.Now().Add(time.Hour)).Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(domain)); err != nil {
		t.Fatalf("a proof that has not expired was refused: %v", err)
	}
	expired := signedUntil(t, time.Now().Add(-30*time.Second))
	if err := expired.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(domain)); !errors.Is(err, jwt.ErrExpired) {
		t.Errorf("Verify: err = %v, want jwt.ErrExpired", err)
	}
	if err := expired.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(domain), vp.WithLeeway(time.Minute)); err != nil {
		t.Errorf("Verify with a leeway over the overrun: %v", err)
	}
	raw, err := expired.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vp.ParseJSONPresentation(raw, vp.WithCheckExpiration()); err != nil {
		t.Errorf("WithCheckExpiration reads the document's dates, not the proof's, and refused it: %v", err)
	}

	// AddCustomProof with WithVerifyProof attaches nothing Verify would refuse.
	if err := customProofPresentation(t, did).AddCustomProof(proof, vp.WithVerifyProof(), vp.WithResolver(resolver)); !errors.Is(err, jwt.ErrExpired) {
		t.Errorf("AddCustomProof of an expired proof: err = %v, want jwt.ErrExpired", err)
	}
	if err := customProofPresentation(t, did).AddCustomProof(proof, vp.WithVerifyProof(), vp.WithResolver(resolver), vp.WithLeeway(time.Minute)); err != nil {
		t.Errorf("AddCustomProof with a leeway over the overrun: %v", err)
	}
}
