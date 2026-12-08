package vp

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/jose"
)

type JWTPresentation struct {
	signingInput string                 // JWT header.payload (base64 encoded)
	payloadData  PresentationData       // Parsed payload as PresentationData
	jwtClaims    map[string]interface{} // Top-level JWT claims (iss, aud, nonce, ...)
	signature    string                 // JWT signature (if signed)
	signingKey   jwt.SigningKey         // Verification method the header names; zero for a parsed presentation
}

var _ Presentation = (*JWTPresentation)(nil)

func NewJWTPresentation(vpc PresentationContents, opts ...PresentationOpt) (*JWTPresentation, error) {
	options, err := checkOptions(opts, optrules.Build, optrules.JWT11)
	if err != nil {
		return nil, err
	}
	// Convert PresentationContents to PresentationData
	m, err := serializePresentationContents(&vpc, carryByValue)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize presentation contents: %w", err)
	}

	payloadData := PresentationData(m)

	// Extract other claims from presentationContents
	otherClaims := map[string]interface{}{}
	if vpc.Holder != "" {
		otherClaims["iss"] = vpc.Holder
		otherClaims["sub"] = vpc.Holder
	}
	if !vpc.ValidUntil.IsZero() {
		otherClaims["exp"] = vpc.ValidUntil.Unix()
	}
	if !vpc.ValidFrom.IsZero() {
		otherClaims["iat"] = vpc.ValidFrom.Unix()
		otherClaims["nbf"] = vpc.ValidFrom.Unix()
	}
	if vpc.ID != "" {
		otherClaims["jti"] = vpc.ID
	}

	// Build payload with vp claim and other claims
	payload := map[string]interface{}{
		"vp": payloadData,
	}
	// Add other claims to payload
	for key, value := range otherClaims {
		payload[key] = value
	}

	maps.Copy(payload, challengeDomainClaims(options))

	// Resolve the VM so alg reflects the key it actually holds, and so a kid
	// that does not exist or is not granted authentication is caught here.
	signingKey, err := jwt.ResolveSigningKey(context.Background(), vpc.Holder, "authentication",
		options.verificationMethodKey, options.resolver)
	if err != nil {
		return nil, err
	}

	header := map[string]interface{}{
		"typ": "JWT",
		"alg": signingKey.Alg,
		"kid": signingKey.ID,
	}

	// Encode header and payload
	headerEncoded, err := jwtutil.EncodeSegment(header)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal header: %w", err)
	}
	if err := jwtutil.CheckHeaderToSign(headerEncoded, signingKey.ID); err != nil {
		return nil, err
	}

	payloadEncoded, err := jwtutil.EncodeSegment(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal payload: %w", err)
	}

	// Create signing input (header.payload)
	signingInput := headerEncoded + "." + payloadEncoded

	e := &JWTPresentation{
		signingInput: signingInput,
		payloadData:  payloadData,
		jwtClaims:    payload,
		signature:    "",
		signingKey:   signingKey,
	}

	// Return JWTPresentation
	return e, e.executeOptions(opts...)
}

func ParseJWTPresentation(rawJWT string, opts ...PresentationOpt) (*JWTPresentation, error) {
	if _, err := checkOptions(opts, optrules.Verify, optrules.JWT11); err != nil {
		return nil, err
	}
	if !isJWTPresentation(rawJWT) {
		return nil, fmt.Errorf("invalid JWT format")
	}

	// prevent " from marshalling to json
	rawJWT = strings.Trim(rawJWT, "\"")

	// Split JWT into parts
	parts := strings.Split(rawJWT, ".")

	// Extract the payload and header
	headerEncoded := parts[0]
	payloadEncoded := parts[1]
	// Read by the rules VerifyJWT reads it with, so parsing refuses what
	// verifying would.
	if _, err := jwtutil.DecodeHeaderSegment(headerEncoded); err != nil {
		return nil, fmt.Errorf("invalid JWT header: %w", err)
	}
	signature := ""
	if len(parts) == 3 {
		signature = parts[2]
	}

	// Decode the payload and header
	payloadBytes, err := jose.DecodeSegment(payloadEncoded)
	if err != nil {
		return nil, fmt.Errorf("failed to decode payload: %w", err)
	}

	payloadMap, err := jwtutil.DecodeJSONObject(payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
	}

	// Store the vp claim in payload as payloadData
	vpData, ok := payloadMap["vp"]
	if !ok {
		return nil, fmt.Errorf("vp claim not found in JWT payload")
	}

	vpMap, ok := vpData.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("vp claim is not a valid JSON object")
	}
	if err := refuseEmptyCredentialList(PresentationData(vpMap)); err != nil {
		return nil, err
	}
	if err := openEnvelopedEntries(PresentationData(vpMap)); err != nil {
		return nil, err
	}

	// Create signing input (header.payload)
	signingInput := headerEncoded + "." + payloadEncoded

	e := &JWTPresentation{
		signingInput: signingInput,
		payloadData:  PresentationData(vpMap),
		jwtClaims:    payloadMap,
		signature:    signature,
	}

	return e, e.executeOptions(opts...)
}

// Deprecated: prefer AddProofByProvider with a signer provider; this legacy signing helper may be removed in a future release.
func (j *JWTPresentation) AddProof(priv string, opts ...PresentationOpt) error {
	defaultSigner, err := signer.NewDefaultProvider(priv)
	if err != nil {
		return fmt.Errorf("failed to create default signer: %w", err)
	}
	return j.AddProofByProvider(defaultSigner, opts...)
}

func (j *JWTPresentation) AddProofByProvider(provider signer.SignerProvider, opts ...PresentationOpt) error {
	if provider == nil {
		return fmt.Errorf("signer provider cannot be nil")
	}
	o, err := checkOptions(opts, optrules.Sign, optrules.JWT11)
	if err != nil {
		return err
	}
	if err := refuseOverwrite(j.signature, o); err != nil {
		return err
	}

	// WithChallenge/WithDomain may be given at signing time, as with JSON
	// presentations; they overwrite nonce/aud and the payload is re-encoded.
	// Worked out here, written at the end: see pendingChallengeDomain.
	claims, signingInput, err := j.pendingChallengeDomain(o)
	if err != nil {
		return err
	}
	if err := j.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}

	// Sign checks the 64-byte r||s shape and verifies the signature against
	// the key the header names, so a signer that does not hold that key fails
	// here instead of at the verifier.
	signature, err := j.signingKey.Sign(signingInput, provider)
	if err != nil {
		return err
	}

	j.jwtClaims, j.signingInput, j.signature = claims, signingInput, signature
	return nil
}

func (j *JWTPresentation) GetSigningInput() ([]byte, error) {
	return []byte(j.signingInput), nil
}

// AddCustomProof attaches a signature made outside the SDK over GetSigningInput.
// It is held to the same check as every signing path: the signature must be
// 64-byte r||s and verify against the verification method the header names.
// A high-S signature is attached as its low-S twin (s replaced by n-s): both
// verify, and one form keeps one Hash().
func (j *JWTPresentation) AddCustomProof(proof *dto.Proof, opts ...PresentationOpt) error {
	if proof == nil {
		return fmt.Errorf("proof cannot be nil")
	}
	if len(proof.Signature) == 0 {
		return fmt.Errorf("proof signature cannot be empty")
	}

	o, err := checkOptions(opts, optrules.Attach, optrules.JWT11)
	if err != nil {
		return err
	}
	if err := refuseOverwrite(j.signature, o); err != nil {
		return err
	}

	if err := j.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}

	signature, err := j.signingKey.Accept(j.signingInput, proof.Signature)
	if err != nil {
		return err
	}
	j.signature = signature
	return nil
}

func (j *JWTPresentation) Verify(opts ...PresentationOpt) error {
	if _, err := checkOptions(opts, optrules.Verify, optrules.JWT11); err != nil {
		return err
	}
	opts = append(verifyOptions(opts), WithVerifyProof())

	return j.executeOptions(opts...)
}

func (j *JWTPresentation) Serialize() (interface{}, error) {
	if j.signature != "" {
		// Signed JWT
		return j.signingInput + "." + j.signature, nil
	} else {
		// Unsigned JWT
		return j.signingInput, nil
	}
}

func (j *JWTPresentation) GetContents() ([]byte, error) {
	return (*jsonmap.JSONMap)(&j.payloadData).ToJSON()
}

func (j *JWTPresentation) GetType() string {
	return "JWT"
}

func (j *JWTPresentation) ExtractField(path string) interface{} {
	return extractFieldFromMap(j.payloadData, path)
}

func (j *JWTPresentation) executeOptions(opts ...PresentationOpt) error {
	options := getOptions(opts...)

	if err := checkCredentialCount(PresentationData(j.payloadData), options); err != nil {
		return fmt.Errorf("failed to verify presentation: %w", err)
	}

	if options.isCheckExpiration {
		// Same split as the credential path: validFrom/validUntil (or
		// issuanceDate/expirationDate) describe the presentation and sit in the
		// payload, exp/nbf describe the token and sit
		// in the top-level claims this builder also writes. Checking one pair and
		// not the other let a presentation past its own exp verify.
		//
		// The document's own window is reported first, so a presentation that was
		// already refused keeps the message it had; the RFC 7519 wording appears
		// only for tokens whose exp or nbf nothing else covers.
		if err := checkExpiration(PresentationData(j.payloadData), options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
		if err := jwtutil.CheckTimeClaims(j.jwtClaims, options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
	}

	if options.isVerifyProof {
		// Same reason as the vp+jwt path: Serialize returns any and, when there
		// is no signature, returns the two-segment signing input — which reaches
		// VerifyJWT as "invalid JWT format" instead of saying it is unsigned.
		if j.signature == "" {
			return fmt.Errorf("presentation is not signed")
		}

		verifier := jwt.NewJWTVerifier(options.resolver)
		if err := verifier.VerifyJWT(j.signingInput + "." + j.signature); err != nil {
			return fmt.Errorf("failed to verify presentation: %w", err)
		}
		if err := checkChallengeAndDomain(j.jwtClaims, options); err != nil {
			return fmt.Errorf("failed to verify presentation: %w", err)
		}
	}

	// The enclosed credentials last: each costs a DID resolution and a proof
	// check, so a presentation the holder's own proof refuses costs none.
	if options.isValidateVC {
		if err := verifyCredentials(PresentationData(j.payloadData), options); err != nil {
			return fmt.Errorf("failed to verify presentation: %w", err)
		}
	}

	return nil
}

// pendingChallengeDomain returns the claims and signing input that this call's
// challenge and domain would produce, WITHOUT writing them into j. With neither
// option set it returns what j already holds.
//
// The same shape as JOSEPresentation.pendingChallengeDomain, for the same
// reason. This used to write into j directly — the claims, the signing input,
// and j.signature = "" to clear the old signature so the token could be signed
// again — ahead of three steps that can fail. A signed presentation re-signed
// with a new challenge, where signing then failed, came back with the new nonce
// and no signature, from a call that returned an error. The caller commits the
// result only once there is a signature to go with it.
func (j *JWTPresentation) pendingChallengeDomain(options *presentationOptions) (map[string]interface{}, string, error) {
	if options.challenge == "" && options.domain == "" {
		return j.jwtClaims, j.signingInput, nil
	}
	if j.jwtClaims == nil {
		return nil, "", fmt.Errorf("presentation has no JWT claims to update")
	}

	set := challengeDomainClaims(options)
	claims := make(map[string]interface{}, len(j.jwtClaims)+len(set))
	maps.Copy(claims, j.jwtClaims)
	maps.Copy(claims, set)

	signingInput, err := jwtutil.SetPayloadClaims(j.signingInput, set)
	if err != nil {
		return nil, "", fmt.Errorf("failed to set nonce and aud: %w", err)
	}
	return claims, signingInput, nil
}

// challengeDomainClaims maps WithChallenge and WithDomain to the JWT claims
// OpenID4VP and VC-JWT use for them: nonce (replay protection) and aud (the
// intended verifier). Constructors and signing calls of both JWT formats write
// them from here.
func challengeDomainClaims(options *presentationOptions) map[string]interface{} {
	claims := map[string]interface{}{}
	if options.challenge != "" {
		claims["nonce"] = options.challenge
	}
	if options.domain != "" {
		claims["aud"] = options.domain
	}
	return claims
}

// checkAudience checks a presentation's aud claim against WithExpectedDomain,
// the verifier's identity: a present aud must list it (RFC 7519 §4.1.3). With
// no expected domain a present aud is not checked, which §4.1.3 does not
// allow a verifier; WithRequireAudience makes that an error instead.
//
// WithRequireAudience alone used to pass a presentation that named no audience
// at all, and refuse one that did — exactly backwards from what the option says,
// and it left a verifier believing it had closed the replay the aud claim exists
// to prevent while accepting the unbound presentations it meant to reject.
func checkAudience(aud interface{}, options *presentationOptions) error {
	if options.expectedDomain != "" {
		ok, err := audContains(aud, options.expectedDomain)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("aud %q does not match expected domain %q: %w", errtext.Clip(fmt.Sprint(aud)), options.expectedDomain, ErrDomainMismatch)
		}
		return nil
	}
	if options.requireAudience {
		return ErrAudienceUnbound
	}

	return nil
}

// audContains reports whether the aud claim includes domain. RFC 7519 §4.1.3
// makes aud a string or an array of strings, so any other value, or an array
// with a member that is not a string, is an error rather than a miss. An
// absent aud (nil) includes nothing.
func audContains(aud interface{}, domain string) (bool, error) {
	switch v := aud.(type) {
	case nil:
		return false, nil
	case string:
		return v == domain, nil
	case []interface{}:
		found := false
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return false, fmt.Errorf("aud must be a string or an array of strings, got an array holding %T", item)
			}
			found = found || s == domain
		}
		return found, nil
	case []string:
		for _, s := range v {
			if s == domain {
				return true, nil
			}
		}
		return false, nil
	}
	return false, fmt.Errorf("aud must be a string or an array of strings, got %T", aud)
}
