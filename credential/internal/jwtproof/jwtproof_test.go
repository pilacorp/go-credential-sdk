package jwtproof

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/jose"
)

// RFC 7515 §5.3: header parameter names compare code point by code point,
// so only "kid"
// names the key; a "KID" beside it must not replace it.
func TestKidCaseSensitive(t *testing.T) {
	enc := func(header string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30." +
			base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	}
	cases := []struct {
		header string
		want   string
	}{
		{`{"alg":"ES256K","kid":"did:a#1"}`, "did:a#1"},
		{`{"alg":"ES256K","KID":"did:a#1"}`, ""},
		{`{"alg":"ES256K","kid":"did:a#1","KID":"did:evil#2"}`, "did:a#1"},
	}
	for _, c := range cases {
		tok, err := Parse(enc(c.header))
		if err != nil {
			t.Fatalf("%s: %v", c.header, err)
		}
		if got := tok.Kid(); got != c.want {
			t.Errorf("%s: kid = %q, want %q", c.header, got, c.want)
		}
	}
}

// RFC 7519 §7.2 step 10: the payload of a JWT is a JSON object. A payload that
// is not one is refused, not read as a JWT without claims.
func TestParse_PayloadNotAnObject(t *testing.T) {
	enc := base64.RawURLEncoding
	for _, payload := range []string{`[]`, `"x"`, `null`, `{`} {
		jwt := enc.EncodeToString([]byte(`{"alg":"ES256K"}`)) + "." + enc.EncodeToString([]byte(payload)) + "." + enc.EncodeToString(make([]byte, 64))
		if tok, err := Parse(jwt); !errors.Is(err, jose.ErrMalformed) {
			t.Errorf("payload %s: token %v, err = %v, want jose.ErrMalformed", payload, tok, err)
		}
	}
}
