package jwt

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"strings"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// JWTVerifier handles JWT verification operations. It always enforces the
// strict-purpose check after crypto verification.
type JWTVerifier struct {
	docResolver verificationmethod.ResolverProvider
	// acceptKey is nil when no rule is set. It is a pointer because a struct
	// that holds a func cannot be compared with ==, as a released JWTVerifier can.
	acceptKey *didresolver.AcceptKeyFunc
	// err is a nil option NewJWTVerifier was given; VerifyJWT returns it.
	err error
}

// VerifierOption mutates JWTVerifier construction.
type VerifierOption func(*JWTVerifier)

// WithAcceptKey sets the rule for the revoked and the expires of the key that
// signed, as vc.WithAcceptKey says. nil is the default: neither.
func WithAcceptKey(accept didresolver.AcceptKeyFunc) VerifierOption {
	return func(v *JWTVerifier) {
		v.acceptKey = nil
		if accept != nil {
			v.acceptKey = &accept
		}
	}
}

// NewJWTVerifier returns a verifier that resolves signers with docResolver. A
// nil option makes every VerifyJWT fail with jose.ErrInvalidArgument.
func NewJWTVerifier(
	docResolver verificationmethod.ResolverProvider,
	opts ...VerifierOption,
) *JWTVerifier {
	v := &JWTVerifier{
		docResolver: docResolver,
	}
	if v.err = optrules.RefuseNil(opts); v.err != nil {
		return v
	}
	for _, opt := range opts {
		opt(v)
	}
	return v
}

// VerifyJWT verifies a JWT token. The cryptographic check goes through
// jose/jws.Verify, which applies the stricter parsing the jose module
// enforces: strict base64url (no pad-bit aliases), UTF-8 header, crit
// rejection, and a header size bound.
//
// It checks the signature and the signer only: aud, exp and nbf (RFC 7519
// §4.1.3-§4.1.5) are left to the caller. vc and vp Verify check them. A
// presentation that names neither holder nor iss is checked with the key its
// kid names, so a caller that needs to know who signed reads that itself.
// The disclosures of a vp+sd-jwt are not seen here: one that conceals its holder
// passes as one without a holder. vp Verify refuses it.
func (v *JWTVerifier) VerifyJWT(tokenString string) error {
	if v == nil {
		return fmt.Errorf("%w: jwt verifier is nil", jose.ErrInvalidArgument)
	}
	if v.err != nil {
		return fmt.Errorf("jwt verifier: %w", v.err)
	}
	// Read the header before the crypto check to get kid and determine
	// purpose and signer. jws.UnverifiedHeader applies the same structural
	// checks jws.Verify does, so a token that passes here will not fail
	// structurally at verification.
	jwsHeader, err := jws.UnverifiedHeader(tokenString)
	if err != nil {
		return fmt.Errorf("invalid JWT: %w", err)
	}
	// UnverifiedHeader checks the header's shape, not whether alg is one the
	// SDK verifies with. Refuse it before resolving any DID, so a token with
	// alg none, HS256 or RS256 costs no network call and the error names the
	// algorithm rather than a resolver failure.
	if alg := jwsHeader.Alg(); alg != AlgES256K && alg != AlgES256 {
		return fmt.Errorf("unsupported algorithm: %.64q", fmt.Sprint(jwsHeader["alg"]))
	}

	kid := jwsHeader.Kid()
	if kid == "" {
		return fmt.Errorf("kid not found in header")
	}

	if v.docResolver == nil {
		return fmt.Errorf("document resolver is not configured")
	}

	// Convert the jws.Header to the map form the existing helper functions
	// expect. The header is untrusted until jws.Verify succeeds.
	header := map[string]interface{}(jwsHeader)

	// The payload is decoded once, here, and read by the purpose helpers.
	// The document resolved first is that of the body's signer for this proof
	// purpose, not of the kid: a key of another document counts only when it
	// lists that key. Only a
	// presentation whose body names no signer is left to the kid.
	// UnverifiedHeader has already refused a token that is not three parts.
	parts := strings.SplitN(tokenString, ".", 3)
	body, err := decodePayload(parts[1])
	if err != nil {
		return err
	}

	purpose, perr := jwtProofPurpose(header, body)
	if perr != nil {
		return perr
	}

	// Which DID signed and which of its methods holds the key are signerkey's
	// rules, shared with the vc+cose and vp+cose routes.
	signed := signerkey.Signed{Format: "JWT", Claims: body, Registered: body, Header: header,
		MatchHeaderIss: purposeFromTyp(header) == signerkey.AssertionMethod,
		TokenKey:       purposeFromTyp(header) != signerkey.Unstated, Purpose: purpose, Kid: kid}
	if v.acceptKey != nil {
		signed.AcceptKey = *v.acceptKey
	}
	return signerkey.Verify(context.Background(), v.docResolver, signed, func(publicKey *ecdsa.PublicKey, alg string) error {
		// Cryptographic verification through jose/jws. This enforces crit
		// rejection (RFC 7515 section 4.1.11), strict base64url (RFC 4648 section 3.5),
		// UTF-8 header (RFC 7515 section 5.2 step 3), 64-byte r||s signature shape,
		// and alg-key curve match. The allowed list is restricted to the alg the
		// verification method's key requires.
		if _, _, err := jws.Verify(tokenString, publicKey, []string{alg}); err != nil {
			return fmt.Errorf("signature verification failed: %w", err)
		}
		return nil
	})
}

// jwtProofPurpose returns the proofPurpose to enforce: assertionMethod for
// credentials, authentication for presentations. The typ header declares one
// and the payload may carry another; signerkey.Settle decides between them.
func jwtProofPurpose(header map[string]interface{}, body map[string]interface{}) (signerkey.Purpose, error) {
	carried, err := signerkey.FromBody("JWT", body)
	if err != nil {
		return signerkey.Unstated, err
	}
	purpose, err := signerkey.Settle(purposeFromTyp(header), fmt.Sprintf("JWT typ %q", header["typ"]), carried)
	if err != nil {
		return signerkey.Unstated, err
	}
	if purpose == signerkey.Unstated {
		return signerkey.Unstated, fmt.Errorf("JWT has neither vc/vp claims nor vc+jwt/vp+jwt typ; cannot determine proofPurpose: %w", jose.ErrMalformed)
	}
	return purpose, nil
}

// purposeFromTyp reads the media types vc-jose-cose gives the two document
// kinds. Anything else, including VC 1.1's "JWT", says nothing and yields
// Unstated. The comparison is case-insensitive and treats a value without "/"
// as "application/" + value, per RFC 7515 section 4.1.9.
//
// This list must cover every typ the parsers accept: vc.isJOSECredentialTyp and
// vp.isJOSEPresentationTyp. A typ they route but this one does not know yields
// Unstated, which drops the decision to the payload alone, and the payload is
// attacker-written, so a token typed as a credential can be judged as a
// presentation and have its issuer go unchecked. That is exactly how vc+sd-jwt
// got through while only the parser knew it. Teaching a parser a new media type
// means teaching this function the same one.
//
// vp+sd-jwt (vc-jose-cose §3.2.2) is a presentation like vp+jwt. This
// function and signerkey read the signed payload, so the vp parser refuses
// type, holder and iss from a disclosure (vp.vpSignedReadClaims).
func purposeFromTyp(header map[string]interface{}) signerkey.Purpose {
	h := jws.Header(header)
	switch {
	case h.TypIs("vc+jwt"), h.TypIs("vc+sd-jwt"):
		return signerkey.AssertionMethod
	case h.TypIs("vp+jwt") || h.TypIs("vp+sd-jwt"):
		return signerkey.Authentication
	}
	return signerkey.Unstated
}

// decodePayload reads the JWS payload as module jose does: base64url without
// padding (RFC 7515 §2) with its pad bits zero (RFC 4648 §3.5), then a JSON
// object in UTF-8 (RFC 7519 §7.2 step 10), so these claims are the bytes signed.
func decodePayload(payloadB64 string) (map[string]interface{}, error) {
	body, err := jwtutil.DecodeSegmentObject(payloadB64)
	if err != nil {
		return nil, fmt.Errorf("invalid payload: %w", err)
	}
	return body, nil
}
