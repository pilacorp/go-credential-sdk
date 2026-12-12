package vp_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// A VC 1.1 JWT is read by the rules a JwtProof2020 JWT is, since both are the
// VCDM 1.1 §6.3.1 encoding, and at parse: sub and jti are strings (RFC 7519
// §4.1.2, §4.1.7), kid is one (RFC 7515 §4.1.4), cty JWT marks a nested JWT
// (RFC 7519 §5.2), and one token is not both kinds (RFC 8725 §3.12).
func TestParseJWTPresentation_HeaderAndClaimTypes(t *testing.T) {
	seg := func(v interface{}) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	for _, tc := range []struct {
		name          string
		header, claim string // the member set, in one or the other
		value         interface{}
		want          error
	}{
		{"as issued", "", "", nil, nil},
		{"sub and jti strings", "", "jti", "urn:uuid:1", nil},
		{"cty of another type", "cty", "", "json", nil},
		{"sub a number", "", "sub", 7, jose.ErrMalformed},
		{"sub null", "", "sub", nil, jose.ErrMalformed},
		{"jti an array", "", "jti", []string{"urn:uuid:1"}, jose.ErrMalformed},
		{"exp a string", "", "exp", "soon", jose.ErrMalformed},
		{"iss an object", "", "iss", map[string]string{"id": "did:example:a"}, jose.ErrMalformed},
		{"a vp and a vc claim", "", "vc", map[string]string{}, jose.ErrMalformed},
		{"kid a number", "kid", "", 1, jose.ErrMalformed},
		{"cty a number", "cty", "", 1, jose.ErrMalformed},
		{"cty JWT", "cty", "", "jwt", jws.ErrUnsupportedHeader},
	} {
		header := map[string]interface{}{"typ": "JWT", "alg": "ES256", "kid": "did:example:a#key-1"}
		claims := map[string]interface{}{"iss": "did:example:a", "sub": "did:example:b", "vp": map[string]interface{}{
			"@context": []string{"https://www.w3.org/2018/credentials/v1"}, "type": []string{"VerifiablePresentation"}, "holder": "did:example:a",
		}}
		if tc.header != "" {
			header[tc.header] = tc.value
		}
		if tc.claim != "" {
			claims[tc.claim] = tc.value
		}
		_, err := vp.ParseJWTPresentation(seg(header) + "." + seg(claims) + "." + strings.Repeat("A", 86))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}
