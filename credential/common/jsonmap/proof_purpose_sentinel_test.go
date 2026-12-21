package jsonmap

import (
	"errors"
	"testing"
)

func TestExpectedProofPurpose_DataIntegrityMismatch(t *testing.T) {
	m := JSONMap{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":     []interface{}{"VerifiableCredential"},
		"proof": map[string]interface{}{
			"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofPurpose": "authentication",
			"verificationMethod": "did:example:a#key-1", "proofValue": "z1",
		},
	}
	if ok, err := m.VerifyProof(counted(), "", WithExpectedProofPurpose("assertionMethod")); ok || !errors.Is(err, ErrProofPurposeMismatch) {
		t.Fatalf("VerifyProof = %v, %v, want ErrProofPurposeMismatch", ok, err)
	}
}
