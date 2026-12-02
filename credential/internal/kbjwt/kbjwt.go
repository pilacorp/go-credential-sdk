// Package kbjwt verifies the Key Binding JWT of an SD-JWT (RFC 9901 section
// 4.3) for both the credential and the presentation paths, so the two apply
// the same checks.
package kbjwt

import (
	"crypto"
	"fmt"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/jose/jwk"
	josesdjwt "github.com/pilacorp/go-credential-sdk/jose/sdjwt"

	"github.com/pilacorp/go-credential-sdk/credential/common/sdjwt"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
)

// DefaultMaxAge is the oldest iat a KB-JWT may carry when the caller sets no
// maximum age.
const DefaultMaxAge = 5 * time.Minute

// Params are the verifier's expectations for the KB-JWT.
type Params struct {
	Audience  string
	Nonce     string
	MaxAge    time.Duration // DefaultMaxAge when zero
	ClockSkew time.Duration
}

// Check refuses a policy that cannot be applied, so the caller learns of it
// before any signature or DID is checked.
func (p Params) Check() error {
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

// Verify checks kbJWT against the holder key in the cnf.jwk of the
// Issuer-signed payload and against the SD-JWT the verifier received: the
// issuer-signed JWT (signingInput and signature) followed by disclosures.
// kind names the token in error messages ("credential" or "presentation").
// p must have passed Check.
func Verify(kind, signingInput, signature string, disclosures []string, kbJWT string, p Params) error {
	if kbJWT == "" {
		return fmt.Errorf("KB-JWT required but not present")
	}
	holderKey, sdHash, err := Binding(kind, signingInput, signature, disclosures)
	if err != nil {
		return err
	}
	maxAge := p.MaxAge
	if maxAge == 0 {
		maxAge = DefaultMaxAge
	}
	if _, err := josesdjwt.VerifyKBJWT(kbJWT, holderKey, josesdjwt.KBVerifyParams{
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

// Binding returns what a KB-JWT is bound to: the holder key in cnf.jwk and the
// sd_hash of the SD-JWT (RFC 9901 section 4.3.1). Both are read from the
// Issuer-signed payload, the bytes the issuer's signature covers, so sd_hash
// uses the _sd_alg the issuer chose. The holder signs and the verifier checks
// with the same two values.
func Binding(kind, signingInput, signature string, disclosures []string) (crypto.PublicKey, string, error) {
	_, payloadSeg, ok := strings.Cut(signingInput, ".")
	if !ok {
		return nil, "", fmt.Errorf("KB-JWT: %s signing input has no payload", kind)
	}
	payload, err := jwtutil.DecodeSegmentObject(payloadSeg)
	if err != nil {
		return nil, "", fmt.Errorf("KB-JWT: decode %s payload: %w", kind, err)
	}
	holderKey, err := cnfKey(payload)
	if err != nil {
		return nil, "", fmt.Errorf("KB-JWT: %w", err)
	}
	alg := sdjwt.DefaultHashAlgorithm
	if v, ok := payload["_sd_alg"].(string); ok {
		alg = v
	}
	sdHash, err := josesdjwt.SDHashWith(SDJWT(signingInput, signature, disclosures), alg)
	if err != nil {
		return nil, "", fmt.Errorf("KB-JWT: %w", err)
	}
	return holderKey, sdHash, nil
}

// SDJWT is the SD-JWT a KB-JWT's sd_hash covers: the Issuer-signed JWT, each
// disclosure followed by "~", without the KB-JWT (RFC 9901 section 4.3.1).
// Split refuses an empty disclosure, so the string is the bytes received.
func SDJWT(signingInput, signature string, disclosures []string) string {
	var sb strings.Builder
	sb.WriteString(signingInput + "." + signature)
	for _, d := range disclosures {
		sb.WriteString("~")
		sb.WriteString(d)
	}
	sb.WriteString("~")
	return sb.String()
}

// cnfKey reads the holder's public key from the cnf.jwk claim of a payload
// (RFC 9901 section 4.1.2, RFC 7800 section 3.2) with jose/jwk.ToPublicKey,
// which refuses a JWK carrying d and a point off its curve.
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
