package sdclaims

import (
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/jose"
)

// A disclosed "Iss" is refused by the class of error a signed one is.
func TestRequireSigned_CaseVariantIsMalformed(t *testing.T) {
	signed := map[string]interface{}{"iss": "did:example:issuer"}
	disclosed := map[string]interface{}{"iss": "did:example:issuer", "Iss": "did:example:other"}
	if err := RequireSigned(signed, disclosed, []string{"iss"}); !errors.Is(err, jose.ErrMalformed) {
		t.Errorf("err = %v, want ErrMalformed", err)
	}
}
