// Package regclaims checks the registered claims of RFC 7519 that hold a name:
// iss, sub, aud and jti, in a JWT this module issues or has verified. The times
// are jose/jwt's. It is not for a Key Binding JWT: RFC 9901 §4.3 leaves the form
// of its aud to the protocol, and a client identifier of OpenID4VP 1.0 §5.9.3 such
// as x509_san_dns:client.example.org is not a URI.
package regclaims

import (
	"errors"
	"fmt"

	"github.com/pilacorp/go-credential-sdk/digitalcredential/internal/uri"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// Check reports the first of iss, sub, aud and jti that is present with a value
// RFC 7519 does not give it: iss and sub are a StringOrURI (§4.1.1, §4.1.2), aud
// is one or an array of them (§4.1.3), jti is a string (§4.1.7). A StringOrURI
// holding ":" MUST be a URI (§2). Each claim is OPTIONAL, and an empty aud array
// passes: an issuer may conceal single entries of aud (RFC 9901 §9.7), so
// withholding them leaves one. claims is as jose.DecodeJSONObject yields it. The
// error names the claim and not its value; the caller gives it a class.
func Check(claims map[string]any) error {
	for _, name := range []string{"iss", "sub"} {
		if v, ok := claims[name]; ok {
			if err := stringOrURI(name, v); err != nil {
				return err
			}
		}
	}

	if err := jwt.CheckAud(claims, ""); errors.Is(err, jose.ErrMalformed) {
		return errors.New("aud is not a string or an array of strings")
	}
	entries, isArray := claims["aud"].([]any)
	if aud, ok := claims["aud"]; ok && !isArray {
		entries = []any{aud}
	}
	for _, e := range entries {
		if err := stringOrURI("aud", e); err != nil {
			return err
		}
	}

	if v, ok := claims["jti"]; ok {
		if _, isString := v.(string); !isString {
			return errors.New("jti is not a string")
		}
	}
	return nil
}

func stringOrURI(name string, v any) error {
	s, ok := v.(string)
	if !ok {
		return fmt.Errorf("%s is not a string", name)
	}
	if !uri.StringOrURI(s) {
		return fmt.Errorf("%s holds \":\" and is not a URI", name)
	}
	return nil
}
