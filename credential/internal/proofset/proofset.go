// Package proofset says what the proofs of a JSON-LD document sign and which of
// them a verification checks. vc, vp and the checks they share read it.
package proofset

import (
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// VerifiedProofs returns the proofs VerifyProof(resolver, targetVM, ...)
// of m verifies: every proof when targetVM is "", else the first proof whose
// verificationMethod is targetVM, or none. A check on what a proof carries
// beyond its signature reads this set, so it judges exactly the proofs whose
// signatures were checked and not one a caller merely attached.
func VerifiedProofs(m *jsonmap.JSONMap, targetVM string) ([]dto.Proof, error) {
	proofs, err := m.Proofs()
	if err != nil {
		return nil, err
	}
	if targetVM == "" {
		return proofs, nil
	}
	if i, ok := diproof.ProofFor(proofs, targetVM); ok {
		return proofs[i : i+1], nil
	}
	return nil, nil
}

// RequireProofFor refuses a targetVM no proof of m names, as VerifyProof does,
// for a document read without VerifyProof: a mistyped one would leave the
// checks on VerifiedProofs with nothing to read. It is not for a document about
// to be signed, whose proof is not there yet.
func RequireProofFor(m *jsonmap.JSONMap, targetVM string) error {
	if targetVM == "" {
		return nil
	}
	proofs, err := VerifiedProofs(m, targetVM)
	if err == nil && len(proofs) == 0 {
		err = fmt.Errorf("no proof found for verification method %q", errtext.Clip(targetVM))
	}
	return err
}

// SignsCanonicalForm reports whether any proof on the document signs its
// JSON-LD canonical form. Every suite but JwtProof2020 does. A JwtProof2020
// proof signs the JWT, whose claims the document must repeat key by key, so
// its JSON is already bound by name and not through JSON-LD. Proofs are read
// with Proofs, as VerifyProof reads them.
func SignsCanonicalForm(m *jsonmap.JSONMap) (bool, error) {
	proofs, err := m.Proofs()
	if err != nil {
		return false, err
	}
	for i := range proofs {
		if proofs[i].Type != jsonmap.JwtProof2020 {
			return true, nil
		}
	}
	return false, nil
}

// RefusesUndefinedTerms reports whether making or checking one of proofs
// refuses a document with a term its contexts do not define. The suites that
// canonicalize in safe mode do, the hex proofValue of SDK v1.10.0 and earlier
// included (LegacyHexCanonicalize). A JwtProof2020 signs a JWT. A suite this
// list does not name reports false, so the caller expands the document once
// more and leaves no term unchecked.
func RefusesUndefinedTerms(proofs ...dto.Proof) bool {
	for i := range proofs {
		switch proofs[i].Type {
		case jsonmap.EcdsaSecp256k1Signature2019, jsonmap.JsonWebSignature2020:
			return true
		case jsonmap.DataIntegrityProof:
			if proofs[i].Cryptosuite == jsonmap.ECDSASD2023 || proofs[i].Cryptosuite == jsonmap.ECDSARDFC2019 {
				return true
			}
		}
	}
	return false
}
