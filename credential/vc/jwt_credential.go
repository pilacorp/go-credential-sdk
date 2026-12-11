package vc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/sdjwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/sdclaims"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/jose"
	"golang.org/x/sync/errgroup"
)

type JWTHeaders map[string]interface{}

type JWTCredential struct {
	signingInput string                 // JWT header.payload (base64 encoded)
	payloadData  CredentialData         // The vc claim, parsed as CredentialData
	jwtClaims    map[string]interface{} // Top-level JWT claims (iss, sub, exp, nbf, iat, jti)
	signature    string                 // JWT signature (if signed)
	signingKey   jwt.SigningKey         // Verification method the header names; zero for a parsed credential
}

var _ Credential = (*JWTCredential)(nil)

func NewJWTCredential(vcc CredentialContents, opts ...CredentialOpt) (*JWTCredential, error) {
	// Selective disclosure is issued as vc+sd-jwt only (#100): a VC 1.1 JWT
	// types itself "JWT", so a verifier outside this SDK had no way to tell it
	// carried disclosures. credentialRules refuses the WithSD* options here.
	options, err := checkOptions(opts, optrules.Build, optrules.JWT11)
	if err != nil {
		return nil, err
	}

	m, err := serializeCredentialContents(&vcc)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize credential contents: %w", err)
	}

	vcMap := normalizeCredentialData(m)

	// The option check misses contents that already carry digests: a caller who
	// ran sdjwt.BuildDisclosures and put the processed claims into the contents
	// passes no SD option at all. Building it would produce a JWT carrying
	// digests that ParseJWTCredential then refuses, so it is refused here.
	if carriesSDJWT(vcMap) {
		return nil, fmt.Errorf("NewJWTCredential: contents carry SD-JWT digests: %w", ErrSDJWTRequiresJOSE)
	}

	payloadData := CredentialData(vcMap)

	otherClaims := map[string]interface{}{}
	if vcc.Issuer != "" {
		otherClaims["iss"] = vcc.Issuer
	}
	if len(vcc.Subject) > 0 && vcc.Subject[0].ID != "" {
		otherClaims["sub"] = vcc.Subject[0].ID
	}
	if !vcc.ValidUntil.IsZero() {
		otherClaims["exp"] = vcc.ValidUntil.Unix()
	}
	// iat is when this JWT is built (RFC 7519 §4.1.6). validFrom, written as
	// nbf, is when the document becomes valid and may lie in the past or the
	// future, so it does not state when the JWT was issued.
	jwtutil.SetIssuedAt(otherClaims, time.Now())
	if !vcc.ValidFrom.IsZero() {
		otherClaims["nbf"] = vcc.ValidFrom.Unix()
	}
	if vcc.ID != "" {
		otherClaims["jti"] = vcc.ID
	}

	if err := requireConformingJWT11(payloadData, otherClaims, true); err != nil {
		return nil, fmt.Errorf("NewJWTCredential (ID is written as jti, Issuer as iss, the first subject's ID as sub, ValidFrom as nbf, ValidUntil as exp): %w", err)
	}

	payload := map[string]interface{}{"vc": payloadData}
	for key, value := range otherClaims {
		payload[key] = value
	}

	payloadEncoded, err := jwtutil.MarshalSegment(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal payload: %w", err)
	}

	// The parser's rules run on the bytes that will be signed, whatever Go
	// types the contents held, so the SDK never signs what it refuses. They
	// run before the DID is resolved, which may cost a network call, under a
	// provisional header as joseenv.Seal does: no parse rule reads alg or kid.
	draftHeader, err := encodeJWTHeader(jwt.SigningKey{ID: options.verificationMethodKey, Alg: jwt.AlgES256})
	if err != nil {
		return nil, err
	}
	if _, err := ParseJWTCredential(draftHeader + "." + payloadEncoded + "." + jwtutil.PlaceholderSignature()); err != nil {
		return nil, fmt.Errorf("the SDK cannot parse back this credential: %w", err)
	}

	// Resolve the VM so alg reflects the key it actually holds, and so a kid
	// that does not exist or is not granted assertionMethod is caught here.
	signingKey, err := jwt.ResolveSigningKey(context.Background(), vcc.Issuer, "assertionMethod",
		options.verificationMethodKey, options.resolver)
	if err != nil {
		return nil, err
	}
	// The resolved kid is the full DID URL, longer than the one the caller
	// passed, so the header size is checked again.
	headerEncoded, err := encodeJWTHeader(signingKey)
	if err != nil {
		return nil, err
	}

	e := &JWTCredential{
		signingInput: headerEncoded + "." + payloadEncoded,
		payloadData:  payloadData,
		jwtClaims:    otherClaims,
		signature:    "",
		signingKey:   signingKey,
	}
	return e, e.executeOptions(opts...)
}

// encodeJWTHeader is the VC 1.1 JWT header naming key, refused when a
// verifier would refuse it for its size.
func encodeJWTHeader(key jwt.SigningKey) (string, error) {
	seg, err := jwtutil.MarshalSegment(map[string]interface{}{"typ": "JWT", "alg": key.Alg, "kid": key.ID})
	if err != nil {
		return "", fmt.Errorf("failed to marshal header: %w", err)
	}
	if err := jwtutil.CheckHeaderToSign(seg, key.ID); err != nil {
		return "", err
	}
	return seg, nil
}

func ParseJWTCredential(rawJWT string, opts ...CredentialOpt) (*JWTCredential, error) {
	options, err := checkOptions(opts, optrules.Verify, optrules.JWT11)
	if err != nil {
		return nil, err
	}
	rawJWT = strings.TrimSpace(strings.Trim(rawJWT, "\""))

	// base64url has no "~", so a valid JWT never contains one: a "~" means the
	// SD-JWT combined form. That includes a plain JWT someone appended a "~" to,
	// which used to parse as the plain JWT; there is no reason left to accept it.
	if strings.Contains(rawJWT, "~") {
		return nil, fmt.Errorf("ParseJWTCredential: token is in SD-JWT combined form: %w", ErrSDJWTRequiresJOSE)
	}
	if !isJWTCredential(rawJWT) {
		return nil, fmt.Errorf("invalid JWT format: %w", jose.ErrMalformed)
	}

	parts := strings.Split(rawJWT, ".")
	headerEncoded := parts[0]
	payloadEncoded := parts[1]
	// Read by the rules VerifyJWT reads it with, so parsing refuses what
	// verifying would.
	header, err := jwtutil.DecodeHeaderSegment(headerEncoded)
	if err != nil {
		return nil, fmt.Errorf("invalid JWT header: %w", err)
	}
	if err := jwtutil.CheckVC11Header(header); err != nil {
		return nil, err
	}
	signature := ""
	if len(parts) == 3 {
		signature = parts[2]
	}

	payloadBytes, err := jose.DecodeSegment(payloadEncoded)
	if err != nil {
		return nil, fmt.Errorf("failed to decode payload: %w", err)
	}

	payloadMap, err := jwtutil.DecodeJSONObject(payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
	}
	if _, _, err := jwtutil.KindClaims(payloadMap); err != nil {
		return nil, fmt.Errorf("JWT %w", err)
	}
	if err := jwtutil.CheckClaimTypes(payloadMap); err != nil {
		return nil, fmt.Errorf("JWT %w", err)
	}

	// Digests in the signed payload make it an SD-JWT whether or not any
	// disclosure came with it, so this is checked on the payload, not only on
	// the "~" above.
	if carriesSDJWT(payloadMap) {
		return nil, fmt.Errorf("ParseJWTCredential: payload carries SD-JWT digests: %w", ErrSDJWTRequiresJOSE)
	}

	vcData, ok := payloadMap["vc"]
	if !ok {
		return nil, fmt.Errorf("vc claim not found in JWT payload: %w", jose.ErrMalformed)
	}

	vcMap, ok := vcData.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("vc claim is not a valid JSON object: %w", jose.ErrMalformed)
	}

	// One signature covers the whole payload, so unlike a JSON-LD credential
	// (liftsLegacyHex) no proof a holder adds can ride on the lifted check.
	requireType := vcdm.RequireCredentialType
	if options.legacyDocuments {
		requireType = requireLegacyCredentialType
	}
	if err := requireType(vcMap["type"]); err != nil {
		return nil, err
	}

	signingInput := headerEncoded + "." + payloadEncoded

	e := &JWTCredential{
		signingInput: signingInput,
		payloadData:  CredentialData(vcMap),
		jwtClaims:    payloadMap,
		signature:    signature,
	}

	return e, e.executeOptions(opts...)
}

// carriesSDJWT reports whether a VC 1.1 document or JWT payload carries any
// SD-JWT machinery: _sd_alg, an _sd array, or an array element {"...": digest},
// at any depth.
//
// _sd_alg is looked for at the top of m and inside its vc claim. This SDK wrote
// it under vc; RFC 9901 § 4.1.1 puts it at the top of the payload, which is where
// another implementation's token would carry it. It is not relied on alone,
// because the same section makes it optional: the digests themselves are the
// signal that is always there and always signed.
func carriesSDJWT(m map[string]interface{}) bool {
	if _, ok := m["_sd_alg"]; ok {
		return true
	}
	if vc, ok := m["vc"].(map[string]interface{}); ok {
		if _, ok := vc["_sd_alg"]; ok {
			return true
		}
	}
	return sdclaims.CarriesMachinery(m)
}

// Deprecated: prefer AddProofByProvider with a signer provider; this legacy signing helper may be removed in a future release.
func (j *JWTCredential) AddProof(priv string, opts ...CredentialOpt) error {
	defaultSigner, err := signer.NewDefaultProvider(priv)
	if err != nil {
		return fmt.Errorf("failed to create default signer: %w", err)
	}
	return j.AddProofByProvider(defaultSigner, opts...)
}

func (j *JWTCredential) AddProofByProvider(signerProvider signer.SignerProvider, opts ...CredentialOpt) error {
	if signerProvider == nil {
		return fmt.Errorf("signer provider cannot be nil")
	}
	o, err := checkOptions(opts, optrules.Sign, optrules.JWT11)
	if err != nil {
		return err
	}
	if err := refuseOverwrite(j.signature, o); err != nil {
		return err
	}

	if err := j.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}

	// Sign checks the 64-byte r||s shape and verifies the signature against
	// the key the header names, so a signer that does not hold that key fails
	// here instead of at the verifier.
	signature, err := j.signingKey.Sign(j.signingInput, signerProvider)
	if err != nil {
		return err
	}
	j.signature = signature
	return nil
}

func (j *JWTCredential) GetSigningInput() ([]byte, error) {
	return []byte(j.signingInput), nil
}

// AddCustomProof attaches a signature made outside the SDK over GetSigningInput.
// It is held to the same check as every signing path: the signature must be
// 64-byte r||s and verify against the verification method the header names.
// A high-S signature is attached as its low-S twin (s replaced by n-s): both
// verify, and one form keeps one Hash().
func (j *JWTCredential) AddCustomProof(proof *dto.Proof, opts ...CredentialOpt) error {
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

func (j *JWTCredential) Verify(opts ...CredentialOpt) error {
	if _, err := checkOptions(opts, optrules.Verify, optrules.JWT11); err != nil {
		return err
	}
	// The caller owns opts: append to a copy, never into its spare capacity.
	opts = append(opts[:len(opts):len(opts)], WithVerifyProof())
	return j.executeOptions(opts...)
}

func (j *JWTCredential) Serialize() (any, error) {
	if j.signature == "" {
		return j.signingInput, nil
	}
	return j.signingInput + "." + j.signature, nil
}

// Hash returns the SHA-256 hash (hex-encoded) of the full serialized JWT string
// (header.payload.signature). No canonicalization is
// needed: the serialized JWT is a fixed string, so the hash is deterministic.
// The credential must be signed before hashing.
func (j *JWTCredential) Hash() (string, error) {
	if j.signature == "" {
		return "", fmt.Errorf("credential must be signed before hashing")
	}

	serialized, err := j.Serialize()
	if err != nil {
		return "", fmt.Errorf("failed to serialize credential: %w", err)
	}

	jwtStr, ok := serialized.(string)
	if !ok {
		return "", fmt.Errorf("unexpected serialized credential type %T", serialized)
	}

	hash := sha256.Sum256([]byte(jwtStr))

	return hex.EncodeToString(hash[:]), nil
}

func (j *JWTCredential) GetContents() ([]byte, error) {
	return (*jsonmap.JSONMap)(&j.payloadData).ToJSON()
}

func (j *JWTCredential) GetType() string {
	return "JWT"
}

func (j *JWTCredential) ExtractField(path string) any {
	if j.payloadData == nil {
		return nil
	}
	return extractFieldFromMap(j.payloadData, path)
}

// DecodedDisclosures reports the credential's disclosures. A VC 1.1 JWT carries
// none (#100), so it always returns an empty, non-nil slice and no error — the
// same answer it gave for a plain JWT before, so a caller that asks it of every
// credential keeps working.
//
// Deprecated: selective disclosure is no longer supported on VC 1.1 JWT. Use
// JOSECredential.DecodedDisclosures on a vc+sd-jwt credential.
func (j *JWTCredential) DecodedDisclosures() ([]sdjwt.DecodedDisclosure, error) {
	return []sdjwt.DecodedDisclosure{}, nil
}

// Present always returns ErrSDJWTRequiresJOSE: a VC 1.1 JWT carries no
// disclosures to choose from (#100).
//
// Deprecated: selective disclosure is no longer supported on VC 1.1 JWT. Use
// JOSECredential.Present on a vc+sd-jwt credential.
func (j *JWTCredential) Present(selectedDisclosures []string) (Credential, error) {
	return nil, ErrSDJWTRequiresJOSE
}

func (j *JWTCredential) executeOptions(opts ...CredentialOpt) error {
	options := getOptions(opts...)

	if options.isCheckRevocation && !options.isVerifyProof {
		return fmt.Errorf("credential verification failed: WithCheckRevocation requires WithVerifyProof — the credential's proof must be verified before fetching its status list")
	}

	g := &errgroup.Group{}

	if options.isValidateSchema {
		g.Go(func() error {
			if err := validateCredential(j.payloadData, options); err != nil {
				return fmt.Errorf("validate credential: %w", err)
			}
			return nil
		})
	}

	if options.isVerifyProof {
		g.Go(func() error {
			if j.signature == "" {
				return fmt.Errorf("credential is not signed")
			}
			issuerJWT := j.signingInput + "." + j.signature

			verifier := jwt.NewJWTVerifier(options.resolver)
			if err := verifier.VerifyJWT(issuerJWT); err != nil {
				return fmt.Errorf("verify proof: %w", err)
			}
			// exp and nbf bound the signature, not the credential, so they
			// belong to this check, as on vc+jwt, and not to the optional
			// expiry check on the document's dates.
			if err := jwtutil.CheckTimeClaims(j.jwtClaims, options.leeway); err != nil {
				return fmt.Errorf("verify proof: %w", err)
			}
			if err := jwtutil.CheckExpectedAudience(j.jwtClaims, options.expectedAudience); err != nil {
				return fmt.Errorf("verify proof: %w", err)
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return fmt.Errorf("credential verification failed: %w", err)
	}
	if options.verifiesConformance() {
		if err := requireConformingJWT11(j.payloadData, j.jwtClaims, false); err != nil {
			return fmt.Errorf("credential verification failed: %w", err)
		}
	}

	// Revocation check runs after the proof is verified: an unsigned or
	// forged credential must not trigger a GET to the statusListCredential
	// URL the attacker chose.
	if options.isCheckRevocation {
		// VC Data Model v1.1 (W3C REC 2022-03-03) §6.3.1: when "iss"
		// is present it sets the issuer.
		iss, _ := j.jwtClaims["iss"].(string)
		if err := checkRevocation(j.payloadData, options, iss); err != nil {
			return fmt.Errorf("credential verification failed: check revocation: %w", err)
		}
	}

	if options.isCheckExpiration {
		// Without a proof check, the document's own window is reported
		// first, as before. With one, the JWT's exp and nbf already refused
		// in the proof step above.
		if err := checkExpiration(j.payloadData, options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
		// Without a proof check, nothing above read the JWT's exp and nbf,
		// and WithCheckExpiration has always included them.
		if !options.isVerifyProof {
			if err := jwtutil.CheckTimeClaims(j.jwtClaims, options.leeway); err != nil {
				return fmt.Errorf("failed to check expiration: %w", err)
			}
		}
	}

	return nil
}
