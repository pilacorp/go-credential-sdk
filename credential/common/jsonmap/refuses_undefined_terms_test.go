package jsonmap_test

import (
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
)

// Only the suites that canonicalize in safe mode refuse an undefined term.
func TestRefusesUndefinedTerms(t *testing.T) {
	hexValue := dto.Proof{Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019", ProofValue: "25594"}
	jwtProof := dto.Proof{Type: "JwtProof2020"}
	for name, tc := range map[string]struct {
		proofs []dto.Proof
		want   bool
	}{
		"none":                          {nil, false},
		"ecdsa-rdfc-2019":               {[]dto.Proof{{Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019", ProofValue: "z3abc"}}, true},
		"ecdsa-rdfc-2019, legacy hex":   {[]dto.Proof{hexValue}, false},
		"ecdsa-sd-2023":                 {[]dto.Proof{{Type: "DataIntegrityProof", Cryptosuite: "ecdsa-sd-2023", ProofValue: "u2V0"}}, true},
		"JsonWebSignature2020":          {[]dto.Proof{{Type: "JsonWebSignature2020"}}, true},
		"EcdsaSecp256k1Signature2019":   {[]dto.Proof{{Type: "EcdsaSecp256k1Signature2019"}}, true},
		"JwtProof2020":                  {[]dto.Proof{jwtProof}, false},
		"a suite the SDK does not know": {[]dto.Proof{{Type: "DataIntegrityProof", Cryptosuite: "eddsa-jcs-2022", ProofValue: "z3abc"}}, false},
		"one of them does":              {[]dto.Proof{jwtProof, hexValue, {Type: "JsonWebSignature2020"}}, true},
	} {
		if got := jsonmap.RefusesUndefinedTerms(tc.proofs...); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
