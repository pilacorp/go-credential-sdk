package kbjwt

import (
	"strings"
	"testing"
)

// cnf.jwk is read by jose/jwk.ToPublicKey (RFC 7800 §3.2): a JWK carrying a
// private key, or a point off its curve, gives no holder key.
func TestCnfKeyRefusesPrivateAndOffCurveKeys(t *testing.T) {
	// P-256 generator point.
	const x, y = "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY", "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
	for name, tc := range map[string]struct {
		jwk  map[string]interface{}
		want string
	}{
		"private key": {map[string]interface{}{"kty": "EC", "crv": "P-256", "x": x, "y": y, "d": "AAAA"}, "private key"},
		"off curve":   {map[string]interface{}{"kty": "EC", "crv": "P-256", "x": x, "y": x}, "cnf.jwk"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := cnfKey(map[string]interface{}{"cnf": map[string]interface{}{"jwk": tc.jwk}})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one mentioning %q", err, tc.want)
			}
		})
	}
	if _, err := cnfKey(map[string]interface{}{"cnf": map[string]interface{}{"jwk": map[string]interface{}{"kty": "EC", "crv": "P-256", "x": x, "y": y}}}); err != nil {
		t.Fatalf("a public P-256 key was refused: %v", err)
	}
}

// RFC 7800 §3.1: cnf holds a single proof-of-possession key, so at most one
// of jwk, jwe and jku.
func TestCnfKeyRefusesMoreThanOneKey(t *testing.T) {
	const x, y = "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY", "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
	key := map[string]interface{}{"kty": "EC", "crv": "P-256", "x": x, "y": y}
	for name, extra := range map[string]map[string]interface{}{
		"jwk and jku": {"jku": "https://example.com/jwks.json"},
		"jwk and jwe": {"jwe": "eyJhbGciOiJSU0EtT0FFUCJ9.a.b.c.d"},
	} {
		t.Run(name, func(t *testing.T) {
			cnf := map[string]interface{}{"jwk": key}
			for k, v := range extra {
				cnf[k] = v
			}
			_, err := cnfKey(map[string]interface{}{"cnf": cnf})
			if err == nil || !strings.Contains(err.Error(), "only one is allowed") {
				t.Fatalf("err = %v, want a refusal of a cnf with two keys", err)
			}
		})
	}
}
