// Package jwtproof reads the JWT of a JwtProof2020 proof: its shape and
// header rules, checked once before any DID is resolved, so
// credential/common/crypto and credential/common/jsonmap hold one copy of
// them and the rule is not part of the exported API.
package jwtproof

import (
	"crypto/ecdsa"
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// Alg is the one algorithm a JwtProof2020 JWT is checked under. RFC 8812
// §3.3: ES256K is the only JOSE algorithm for secp256k1 keys. ES256K-R, the
// recoverable form some did-jwt versions write, is not registered and its
// 65-byte signature is not a JWS signature (RFC 8812 §3.2: the 64-octet
// sequence is the JWS Signature).
const Alg = "ES256K"

// Token is a JwtProof2020 JWT taken apart, before its signature is checked:
// every value in it is untrusted until jws.Verify succeeds on Raw.
type Token struct {
	Raw    string
	Header jws.Header
	Claims map[string]interface{}
}

// Kid is the header's key ID, "" when absent.
func (t Token) Kid() string { return t.Header.Kid() }

// Parse reads a compact JWT by the rules jose/jws.Verify applies (three
// parts, strict base64url, a JSON-object header, crit and b64 refused), then
// the header rules VCDM 1.1 §6.3.1 sets for a JWT-encoded credential: "alg
// MUST be set for digital signatures", here ES256K, and "typ, if present,
// MUST be set to JWT", compared as a media type (RFC 7515 §4.1.9). cty "JWT"
// marks a nested JWT (RFC 7519 §5.2), which this proof does not carry. kid,
// when present, must be a string. The payload is decoded once, as a JSON
// object read by module jose's rules.
func Parse(jwt string) (Token, error) {
	if jwt == "" {
		return Token{}, fmt.Errorf("JwtProof2020 proof is missing jwt")
	}
	header, err := jws.UnverifiedHeader(jwt)
	if err != nil {
		return Token{}, fmt.Errorf("invalid JWT: %w", err)
	}
	if alg := header.Alg(); alg != Alg {
		return Token{}, fmt.Errorf("JWT header alg %q is not supported: want %s: %w", errtext.Clip(alg), Alg, jose.ErrUnsupportedAlg)
	}
	if err := jwtutil.CheckVC11Typ(header); err != nil {
		return Token{}, err
	}
	if cty, present := header["cty"]; present {
		s, ok := cty.(string)
		if !ok {
			return Token{}, fmt.Errorf("JWT header cty must be a string: %w", jose.ErrMalformed)
		}
		if (jws.Header{"typ": s}).TypIs("JWT") {
			return Token{}, fmt.Errorf("JWT header cty must not be JWT: a nested JWT is not a JwtProof2020 proof: %w", jws.ErrUnsupportedHeader)
		}
	}
	if kid, present := header["kid"]; present {
		if _, ok := kid.(string); !ok {
			return Token{}, fmt.Errorf("JWT header kid must be a string: %w", jose.ErrMalformed)
		}
	}
	payload, err := jws.UnverifiedPayload(jwt)
	if err != nil {
		return Token{}, fmt.Errorf("invalid JWT: %w", err)
	}
	claims, err := jwtutil.DecodeJSONObject(payload)
	if err != nil {
		return Token{}, fmt.Errorf("JWT payload is not a JSON object: %w", err)
	}
	// iss, sub, jti, exp, nbf, iat, the vc or vp claim and the issuer or
	// holder under it are read when the body is bound to the claims (jwtbind)
	// and when the signer is chosen (signerkey), before their own checks; their
	// types are settled once, here.
	if err := jwtutil.CheckClaimTypes(claims); err != nil {
		return Token{}, fmt.Errorf("JWT %w", err)
	}
	return Token{Raw: jwt, Header: header, Claims: claims}, nil
}

// Verify checks the token's signature with pub under ES256K: a 64-byte R||S
// over the received header.payload, the key on secp256k1 (jose/jws.Verify).
func (t Token) Verify(pub *ecdsa.PublicKey) error {
	if _, _, err := jws.Verify(t.Raw, pub, []string{Alg}); err != nil {
		return fmt.Errorf("JWT signature verification failed: %w", err)
	}
	return nil
}
