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

	"github.com/pilacorp/go-credential-sdk/credential/internal/joseenv"
)

// ErrKeyBinding is wrapped by every refusal of a token's key binding: a
// token that binds a holder key while the verifier has not said whether that
// binding counts, a KB-JWT the verifier asked for and did not get (RFC 9901
// §7.3 step 2), and one that does not verify (step 5).
var ErrKeyBinding = errors.New("key binding JWT refused")

// The iat window when the caller sets none, the same as in package
// digitalcredential: a holder's clock runs a few seconds apart from the
// verifier's, and with no skew a KB-JWT stamped by a clock ahead is refused.
const (
	defaultMaxAge    = 5 * time.Minute
	defaultClockSkew = time.Minute
)

// Policy is the verifier's decision on key binding. WithKBJWT,
// WithKBJWTNotRequired, WithKBJWTMaxAge and WithKBJWTClockSkew set it. The
// zero value is a verifier that has not decided: see Admit.
type Policy struct {
	Required    bool
	NotRequired bool
	Audience    string
	Nonce       string
	MaxAge      time.Duration  // defaultMaxAge when zero
	ClockSkew   *time.Duration // defaultClockSkew when nil; zero allows none
}

// Set reports whether the caller asked for a check of a KB-JWT, so an option
// table can refuse it where none is made. A zero MaxAge or ClockSkew bounds
// nothing on its own, so it does not count, and neither does NotRequired,
// which asks for no check.
func (p Policy) Set() bool {
	return p.Required || p.MaxAge != 0 || p.ClockSkew != nil && *p.ClockSkew != 0
}

// Contradicts reports a policy that both requires a KB-JWT and waives it.
func (p Policy) Contradicts() bool { return p.Required && p.NotRequired }

// BoundsOnly reports a maximum age or clock skew without a requirement: a
// bound on a KB-JWT nobody asked to check.
func (p Policy) BoundsOnly() bool {
	return p.Set() && !p.Required
}

// Admit runs before the signature of t is checked, so a refusal costs no DID
// resolution. RFC 9901 §9.5 has the verifier decide whether Key Binding is
// required before it verifies, and never by whether a KB-JWT came:
//   - not required (NotRequired): any token passes, its KB-JWT unread;
//   - required (Required): a policy that cannot be applied and a token without
//     a KB-JWT (§7.3 step 2) are refused;
//   - not decided: an SD-JWT whose signed payload has cnf, the key it is bound
//     to, is refused, with or without a KB-JWT, since anyone who got a copy
//     could present it. One without cnf passes, also when it conceals a claim
//     that could be cnf. §9.7 has a verifier make sure of the claims it needs,
//     and Required is how it says that it needs cnf; a refusal here would push
//     the verifier of a token that is bound to nobody to NotRequired, which
//     gives up the check for every token.
//
// The payload is not verified yet: a forged cnf can only refuse the token here.
func (p Policy) Admit(t joseenv.Token) error {
	if p.NotRequired {
		return nil
	}
	if !p.Required {
		return requireUnbound(t)
	}
	if p.Audience == "" || p.Nonce == "" {
		return fmt.Errorf("WithKBJWT needs a non-empty audience and nonce")
	}
	if p.MaxAge < 0 {
		return fmt.Errorf("WithKBJWTMaxAge cannot be negative")
	}
	if p.ClockSkew != nil && *p.ClockSkew < 0 {
		return fmt.Errorf("WithKBJWTClockSkew cannot be negative")
	}
	if t.KBJWT == "" {
		return fmt.Errorf("%w: WithKBJWT requires one and the token carries none", ErrKeyBinding)
	}
	return nil
}

// requireUnbound refuses an SD-JWT that names the key it is bound to. Only an
// SD-JWT can carry a KB-JWT, so cnf in another token is a claim for the caller.
func requireUnbound(t joseenv.Token) error {
	if !t.SD {
		return nil
	}
	signed, err := t.Signed()
	if err != nil {
		return err
	}
	if _, bound := signed["cnf"]; !bound {
		return nil
	}
	return fmt.Errorf("%w: the token is bound to a holder key (cnf), and this verifier has not said whether its presenter must prove holding that key: "+
		"pass WithKBJWT(audience, nonce) to require a KB-JWT, or WithKBJWTNotRequired to accept the token from anyone who has a copy; "+
		"for a credential inside a presentation, pass vc's option through vp.WithVCValidation", ErrKeyBinding)
}

// Verify checks the KB-JWT of t against the holder key in the signed cnf.jwk
// and the sd_hash of t (RFC 9901 §7.3 step 5). Run it after Admit and after
// the token's own signature is verified, and only when p.Required. Every
// refusal wraps ErrKeyBinding.
func (p Policy) Verify(t joseenv.Token) error {
	holderKey, sdHash, err := Binding(t)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeyBinding, err)
	}
	maxAge := p.MaxAge
	if maxAge == 0 {
		maxAge = defaultMaxAge
	}
	skew := defaultClockSkew
	if p.ClockSkew != nil {
		skew = *p.ClockSkew
	}
	if _, err := josesdjwt.VerifyKBJWT(t.KBJWT, holderKey, josesdjwt.KBVerifyParams{
		Audience:  p.Audience,
		Nonce:     p.Nonce,
		SDHash:    sdHash,
		MaxAge:    maxAge,
		ClockSkew: skew,
	}); err != nil {
		return fmt.Errorf("%w: %w", ErrKeyBinding, err)
	}
	return nil
}

// Binding returns what a KB-JWT on t is bound to: the holder key in cnf.jwk
// and t's sd_hash (RFC 9901 §4.3.1). Both come from the payload the issuer's
// signature covers, so sd_hash uses the _sd_alg the issuer chose. The holder
// signs and the verifier checks with the same two values.
func Binding(t joseenv.Token) (crypto.PublicKey, string, error) {
	signed, err := t.Signed()
	if err != nil {
		return nil, "", err
	}
	holderKey, err := cnfKey(signed)
	if err != nil {
		return nil, "", err
	}
	sdHash, err := t.SDHash()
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
