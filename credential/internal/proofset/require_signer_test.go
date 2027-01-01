package proofset

import (
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/jose"
)

func TestRequireSigner(t *testing.T) {
	by := func(did string) dto.Proof { return dto.Proof{VerificationMethod: did + "#key-1"} }
	for _, tc := range []struct {
		name   string
		proofs []dto.Proof
		ok     bool
	}{
		{"the issuer", []dto.Proof{by("did:example:a")}, true},
		{"a DID the issuer's is a prefix of", []dto.Proof{by("did:example:ab")}, false},
		{"a DID that is a prefix of the issuer's", []dto.Proof{by("did:example:")}, false},
		{"another case", []dto.Proof{by("did:example:A")}, false},
		// VerifyProof has bound a JwtProof2020 proof to the issuer, in any place.
		{"another DID, then the issuer's JwtProof2020", []dto.Proof{by("did:example:b"), {Type: jsonmap.JwtProof2020}}, true},
	} {
		if err := RequireSigner(map[string]interface{}{"issuer": "did:example:a"}, tc.proofs, "issuer", errors.New("not signed by it"), ""); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want accepted = %v", tc.name, err, tc.ok)
		}
	}
}

// No kind of proof is the party's when the document names none.
func TestRequireSigner_AbsentParty(t *testing.T) {
	refusal := errors.New("not signed by it")
	for _, proof := range []dto.Proof{{Type: "DataIntegrityProof", VerificationMethod: "did:example:a#key-1"}, {Type: jsonmap.JwtProof2020}} {
		if err := RequireSigner(map[string]interface{}{}, []dto.Proof{proof}, "holder", refusal, ""); !errors.Is(err, refusal) {
			t.Errorf("%s: err = %v, want the refusal", proof.Type, err)
		}
	}
}

// A member that cannot be read is malformed, not signed by another party.
func TestRequireSigner_UnreadableParty(t *testing.T) {
	refusal := errors.New("not signed by it")
	proofs := []dto.Proof{{Type: "DataIntegrityProof", VerificationMethod: "did:example:a#key-1"}}
	err := RequireSigner(map[string]interface{}{"issuer": []interface{}{"did:example:a"}}, proofs, "issuer", refusal, "")
	if !errors.Is(err, jose.ErrMalformed) || errors.Is(err, refusal) {
		t.Errorf("err = %v, want ErrMalformed alone", err)
	}
}

// The issuer makes a JwtProof2020, whatever that names, and the proof that names no DID.
