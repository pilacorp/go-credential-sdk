package signerkey

import (
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/jose"
)

// A document that contradicts itself about its kind or its signer is
// malformed on the JOSE and COSE routes, as it is under JwtProof2020.
func TestContradictoryDocument_IsMalformed(t *testing.T) {
	if _, err := Settle(AssertionMethod, "typ vc+jwt", Authentication); !errors.Is(err, jose.ErrMalformed) {
		t.Errorf("a credential typ on a presentation: err = %v, want jose.ErrMalformed", err)
	}
	for name, claims := range map[string]map[string]interface{}{
		"iss is not issuer":      {"iss": "did:example:a", "issuer": "did:example:b"},
		"neither iss nor issuer": {},
		"issuer in another case": {"iss": "did:example:a", "Issuer": "did:example:b"},
		"vc.issuer is not iss":   {"iss": "did:example:a", "vc": map[string]interface{}{"issuer": "did:example:b"}},
		"issuer.id is not iss":   {"iss": "did:example:a", "issuer": map[string]interface{}{"id": "did:example:b"}},
	} {
		if _, err := SignerOf("JWT", claims, claims, AssertionMethod); !errors.Is(err, jose.ErrMalformed) {
			t.Errorf("%s: err = %v, want jose.ErrMalformed", name, err)
		}
	}
}
