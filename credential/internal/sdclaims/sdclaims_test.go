package sdclaims

import (
	"strings"
	"testing"
)

// Only the claim itself must be signed: names are compared exactly (RFC 7519
// §7.3), so a disclosed "Iss" is a claim like any other.
func TestRequireSigned(t *testing.T) {
	signed := map[string]interface{}{"iss": "did:example:issuer"}
	disclosed := map[string]interface{}{"iss": "did:example:issuer", "Iss": "did:example:other", "Exp": 1}
	if err := RequireSigned(signed, disclosed, []string{"iss", "exp"}); err != nil {
		t.Errorf("claims in other letters: %v", err)
	}
	disclosed["exp"] = 1
	if err := RequireSigned(signed, disclosed, []string{"iss", "exp"}); err == nil || !strings.Contains(err.Error(), `"exp" was selectively disclosed`) {
		t.Errorf("a disclosed exp: err = %v, want it refused", err)
	}
}
