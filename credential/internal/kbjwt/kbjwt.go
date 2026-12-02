// Package kbjwt holds the verifier's Key Binding JWT policy (RFC 9901 §7.3)
// and the binding a KB-JWT is checked against (§4.3), for both the credential
// and the presentation paths, so the two apply the same checks.
package kbjwt

import (
	"crypto"
	"fmt"
	"time"

	"github.com/pilacorp/go-credential-sdk/jose/jwk"
	josesdjwt "github.com/pilacorp/go-credential-sdk/jose/sdjwt"

	"github.com/pilacorp/go-credential-sdk/credential/internal/sdclaims"
)

// DefaultMaxAge is the oldest iat a KB-JWT may carry when the caller sets no
// maximum age.
const DefaultMaxAge = 5 * time.Minute

// Policy is the verifier's expectation of a KB-JWT. The zero value requires
// none. WithKBJWT, WithKBJWTMaxAge and WithKBJWTClockSkew set it.
type Policy struct {
	Required  bool
	Audience  string
	Nonce     string
	MaxAge    time.Duration // DefaultMaxAge when zero
	ClockSkew time.Duration
}

// Presented is what a KB-JWT is checked against: the payload the issuer's
// signature covers, the SD-JWT the verifier received without its KB-JWT
// (RFC 9901 §4.3.1), and the KB-JWT.
type Presented struct {
	Signed map[string]interface{}
	SDJWT  string
	KBJWT  string
}

// Admit runs before the token's signature is checked. Without a requirement
// it refuses a token that carries a KB-JWT: the SDK then takes the verifier
// to expect an SD-JWT, whose final component is empty (RFC 9901 §4), rather
// than accept a KB-JWT unchecked; §7.3 would allow accepting it, so this is
// SDK policy. With one, it refuses a policy that cannot be applied, so the
// caller learns of it before any signature or DID is checked.
func (p Policy) Admit(kbJWT string) error {
	if !p.Required {
		if kbJWT != "" {
			return fmt.Errorf("the SD-JWT carries a key binding JWT and WithKBJWT was not given; pass WithKBJWT to check it, or present the token without it")
		}
		return nil
	}
	if p.Audience == "" || p.Nonce == "" {
		return fmt.Errorf("WithKBJWT needs a non-empty audience and nonce")
	}
	if p.MaxAge < 0 {
		return fmt.Errorf("WithKBJWTMaxAge cannot be negative")
	}
	if p.ClockSkew < 0 {
		return fmt.Errorf("WithKBJWTClockSkew cannot be negative")
	}
	return nil
}

// Verify checks the KB-JWT of t against the holder key in the signed cnf.jwk
// and the sd_hash of t.SDJWT (RFC 9901 §7.3 step 5). Run it after the
// token's own signature is verified, and only when p.Required.
func (p Policy) Verify(t Presented) error {
	if t.KBJWT == "" {
		return fmt.Errorf("KB-JWT required but not present")
	}
	holderKey, sdHash, err := Binding(t.Signed, t.SDJWT)
	if err != nil {
		return err
	}
	maxAge := p.MaxAge
	if maxAge == 0 {
		maxAge = DefaultMaxAge
	}
	if _, err := josesdjwt.VerifyKBJWT(t.KBJWT, holderKey, josesdjwt.KBVerifyParams{
		Audience:  p.Audience,
		Nonce:     p.Nonce,
		SDHash:    sdHash,
		MaxAge:    maxAge,
		ClockSkew: p.ClockSkew,
	}); err != nil {
		return fmt.Errorf("KB-JWT: %w", err)
	}
	return nil
}

// Binding returns what a KB-JWT is bound to: the holder key in cnf.jwk and
// the sd_hash of sdJWT (RFC 9901 §4.3.1). Both come from signed, the payload
// the issuer's signature covers, so sd_hash uses the _sd_alg the issuer
// chose. The holder signs and the verifier checks with the same two values.
func Binding(signed map[string]interface{}, sdJWT string) (crypto.PublicKey, string, error) {
	holderKey, err := cnfKey(signed)
	if err != nil {
		return nil, "", fmt.Errorf("KB-JWT: %w", err)
	}
	sdHash, err := josesdjwt.SDHashWith(sdJWT, sdclaims.HashAlg(signed))
	if err != nil {
		return nil, "", fmt.Errorf("KB-JWT: %w", err)
	}
	return holderKey, sdHash, nil
}

// cnfKey reads the holder's public key from the cnf.jwk claim of a payload
// (RFC 9901 §4.1.2, RFC 7800 §3.2) with jose/jwk.ToPublicKey, which refuses a
// JWK carrying d and a point off its curve.
func cnfKey(payload map[string]interface{}) (crypto.PublicKey, error) {
	cnf, ok := payload["cnf"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("payload has no cnf object; the issuer must set cnf.jwk to bind a holder")
	}
	// RFC 7800 §3.1: cnf MUST represent a single proof-of-possession key, so
	// at most one of jwk, jwe and jku may be present. digitalcredential's
	// cnfKey enforces the same rule.
	n := 0
	for _, m := range []string{"jwk", "jwe", "jku"} {
		if _, ok := cnf[m]; ok {
			n++
		}
	}
	if n > 1 {
		return nil, fmt.Errorf("cnf has more than one of jwk, jwe and jku, and only one is allowed")
	}
	jwkMap, ok := cnf["jwk"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("cnf has no jwk object")
	}
	pub, err := jwk.ToPublicKey(jwkMap)
	if err != nil {
		return nil, fmt.Errorf("cnf.jwk: %w", err)
	}
	return pub, nil
}
