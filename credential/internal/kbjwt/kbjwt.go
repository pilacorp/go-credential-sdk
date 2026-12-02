// Package kbjwt holds the verifier's Key Binding JWT policy (RFC 9901 §7.3)
// and the binding a KB-JWT is checked against (§4.3), for both the credential
// and the presentation paths, so the two apply the same checks.
package kbjwt

import (
	"crypto"
	"errors"
	"fmt"
	"time"

	"github.com/pilacorp/go-credential-sdk/jose/jwk"
	josesdjwt "github.com/pilacorp/go-credential-sdk/jose/sdjwt"

	"github.com/pilacorp/go-credential-sdk/credential/internal/sdclaims"
)

// ErrKeyBinding is wrapped by every refusal of a token's key binding: a
// KB-JWT the verifier asked for and did not get (RFC 9901 §7.3 step 2), and
// one that does not verify (step 5).
var ErrKeyBinding = errors.New("key binding JWT refused")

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

// Set reports whether the caller set any part of the policy, so an option
// table can refuse it where no KB-JWT is checked. A zero MaxAge or ClockSkew
// is the default, the same as not passing the option, so it does not count.
func (p Policy) Set() bool {
	return p.Required || p.MaxAge != 0 || p.ClockSkew != 0
}

// Presented is what a KB-JWT is checked against: the payload the issuer's
// signature covers, the SD-JWT the verifier received without its KB-JWT
// (RFC 9901 §4.3.1), and the KB-JWT.
type Presented struct {
	Signed map[string]interface{}
	SDJWT  string
	KBJWT  string
}

// Admit runs before the token's signature is checked. Whether a KB-JWT is
// checked is the verifier's policy, never the token's (RFC 9901 §7.3 step 1).
// Without a requirement a KB-JWT is split off and not checked (step 3), so it
// is no reason to refuse the token. With one, Admit refuses a policy that
// cannot be applied and a token without a KB-JWT (step 2), so the caller
// learns of either before any DID is resolved.
func (p Policy) Admit(kbJWT string) error {
	if !p.Required {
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
	if kbJWT == "" {
		return fmt.Errorf("%w: WithKBJWT requires one and the token carries none", ErrKeyBinding)
	}
	return nil
}

// Verify checks the KB-JWT of t against the holder key in the signed cnf.jwk
// and the sd_hash of t.SDJWT (RFC 9901 §7.3 step 5). Run it after Admit and
// after the token's own signature is verified, and only when p.Required.
// Every refusal wraps ErrKeyBinding.
func (p Policy) Verify(t Presented) error {
	holderKey, sdHash, err := Binding(t.Signed, t.SDJWT)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeyBinding, err)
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
		return fmt.Errorf("%w: %w", ErrKeyBinding, err)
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
		return nil, "", err
	}
	sdHash, err := josesdjwt.SDHashWith(sdJWT, sdclaims.HashAlg(signed))
	if err != nil {
		return nil, "", fmt.Errorf("sd_hash: %w", err)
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
