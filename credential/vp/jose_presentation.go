package vp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/sdjwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/kbjwt"
	"github.com/pilacorp/go-credential-sdk/credential/internal/sdclaims"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	josesdjwt "github.com/pilacorp/go-credential-sdk/jose/sdjwt"
)

// JOSEPresentation implements W3C VC 2.0 Securing Verifiable Presentations using JOSE (vc-jose-cose).
// In vc-jose-cose, the unsecured Verifiable Presentation is the unencoded JWS payload (flat,
// without the legacy "vp" wrapper claim), and the header carries typ: "vp+jwt".
type JOSEPresentation struct {
	signingInput string           // JWS header.payload (base64 encoded)
	payloadData  PresentationData // Unsecured VP as PresentationData
	signature    string           // JWS signature (if signed)
	signingKey   jwt.SigningKey   // Verification method the header names; zero for a parsed presentation
	disclosures  []string         // SD-JWT disclosures (vp+sd-jwt); nil for vp+jwt
	disclosable  bool             // true when the payload was secured as an SD-JWT
	kbJWT        string           // Key Binding JWT, if present (RFC 9901 §4.3)
}

var _ Presentation = (*JOSEPresentation)(nil)

// NewJOSEPresentation creates a new Verifiable Presentation secured with JOSE per W3C vc-jose-cose.
func NewJOSEPresentation(vpc PresentationContents, opts ...PresentationOpt) (*JOSEPresentation, error) {
	// Ensure W3C VC 2.0 context is present if no context specified
	if len(vpc.Context) == 0 {
		vpc.Context = []interface{}{"https://www.w3.org/ns/credentials/v2"}
	}

	m, err := serializePresentationContents(&vpc)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize presentation contents: %w", err)
	}

	payloadData := PresentationData(m)
	options := getOptions(opts...)

	// Refuse before signing what ParseJOSEPresentation would refuse after. The
	// caller's own @context survives the default above, so a v1 document used to
	// be signed under a vp+jwt label with nothing objecting.
	if err := requireJOSEPresentation(payloadData); err != nil {
		return nil, err
	}

	// Embedded credentials become EnvelopedVerifiableCredential entries, which
	// vc-jose-cose requires ("Verifiable Credentials secured in verifiable
	// presentations MUST use the Enveloped Verifiable Credential type"). Data
	// Integrity secures the document from the inside, so there is nothing to
	// envelope and no media type for it; those belong in a JSON presentation.
	if len(vpc.VerifiableCredentials) > 0 {
		envelopedList := make([]interface{}, len(vpc.VerifiableCredentials))
		for i, cred := range vpc.VerifiableCredentials {
			// No nil check here: serializePresentationContents ran above and
			// refuses both a nil interface and an interface holding a nil pointer,
			// so nothing nil reaches this loop.
			joseCred, ok := cred.(*vc.JOSECredential)
			if !ok {
				return nil, fmt.Errorf("credential at index %d is %T: a vp+jwt presentation can only carry "+
					"enveloping-secured credentials; use a JSON presentation for Data Integrity credentials", i, cred)
			}
			serialized, err := joseCred.Serialize()
			if err != nil {
				return nil, fmt.Errorf("failed to serialize credential at index %d: %w", i, err)
			}
			// The assertion cannot be skipped here: signingInput and signature
			// belong to vc.JOSECredential and are not reachable from this package.
			// Swallowing a failed assertion left credStr empty, and the error then
			// came out of envelopeMediaType as "credential is not signed" — right
			// by accident, about the wrong thing.
			credStr, ok := serialized.(string)
			if !ok {
				return nil, fmt.Errorf("credential at index %d serialized to %T, want a token string", i, serialized)
			}
			mediaType, err := envelopeMediaType(credStr)
			if err != nil {
				return nil, fmt.Errorf("credential at index %d: %w", i, err)
			}
			envelopedList[i] = map[string]interface{}{
				"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
				"type":     []interface{}{vc.TypeEnvelopedVC},
				"id":       fmt.Sprintf("data:application/%s,%s", mediaType, credStr),
			}
		}
		payloadData["verifiableCredential"] = envelopedList
	}

	// Challenge/domain map to the standard JWT claims (nonce and aud)
	if options.challenge != "" {
		payloadData["nonce"] = options.challenge
	}
	if options.domain != "" {
		payloadData["aud"] = options.domain
	}

	// Per W3C vc-jose-cose Section 1.1.2.1:
	// "The JWT Claim Names vc and vp MUST NOT be present in any JWT Claims Set"
	delete(payloadData, "vc")
	delete(payloadData, "vp")

	// Without iat the verifier has no signing time to compare a soft revocation
	// against, and would have to guess one from validFrom — a different fact.
	jwtutil.SetIssuedAt(payloadData, time.Now())

	// Selective disclosure (vp+sd-jwt): the named fields become digests and
	// their values disclosures. The holder signs a vp+sd-jwt, so the signer's
	// duty not to make vpSecuredClaims disclosable is checked here, and the
	// parser's own rules run below by parsing the finished token back before
	// anything is signed.
	var disclosures []string
	disclosable := len(options.sdSelectivePaths) > 0
	// The hash algorithm is written to _sd_alg only beside digests. Without
	// paths it would be dropped unchecked and the presentation signed as a
	// plain vp+jwt, so it is refused like any option the format cannot use.
	if !disclosable && options.sdAlg != "" {
		return nil, fmt.Errorf("WithSDHashAlgorithm needs WithSDSelectivePaths: a presentation with nothing disclosable is a vp+jwt and carries no _sd_alg")
	}
	if disclosable {
		result, bErr := sdjwt.BuildDisclosures(sdjwt.BuildDisclosuresInput{
			VC:             payloadData,
			SelectivePaths: options.sdSelectivePaths,
			HashAlgorithm:  options.sdAlg,
		})
		if bErr != nil {
			return nil, fmt.Errorf("failed to build SD-JWT disclosures: %w", bErr)
		}
		if err := requireSecuredClaimsSigned(result.ProcessedVC, result.Disclosures); err != nil {
			return nil, err
		}
		payloadData = PresentationData(result.ProcessedVC)
		disclosures = result.Disclosures
	}

	// Resolve the verification method the header will name, and keep it: every
	// signing path checks the signature it is handed against this key before
	// attaching it, so a signature made by another key fails here rather than at
	// whoever receives the presentation.
	signingKey, err := jwt.ResolveSigningKey(context.Background(), vpc.Holder,
		"authentication", options.verificationMethodKey, options.resolver)
	if err != nil {
		return nil, err
	}

	// Per W3C vc-jose-cose Section 3.1.2: typ MUST/SHOULD be "vp+jwt"
	header := map[string]interface{}{
		"typ": TypeVPJWT,
		"alg": signingKey.Alg,
		"kid": signingKey.ID,
	}
	if disclosable {
		header["typ"] = TypeVPSDJWT
	}

	headerEncoded, err := jwtutil.EncodeSegment(header)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal header: %w", err)
	}
	if err := jwtutil.CheckHeaderToSign(headerEncoded, signingKey.ID); err != nil {
		return nil, err
	}

	payloadEncoded, err := jwtutil.EncodeSegment(payloadData)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal payload: %w", err)
	}

	signingInput := headerEncoded + "." + payloadEncoded

	e := &JOSEPresentation{
		signingInput: signingInput,
		payloadData:  payloadData,
		signature:    "",
		signingKey:   signingKey,
		disclosures:  disclosures,
		disclosable:  disclosable,
	}
	// The SDK never signs what it cannot parse back: the parser's SD-JWT
	// rules and jose/sdjwt.Split's caps run on the finished token, with a
	// placeholder signature of the final length.
	if disclosable {
		probe := *e
		probe.signature = jwtutil.PlaceholderSignature()
		token, err := probe.Serialize()
		if err != nil {
			return nil, err
		}
		if _, err := ParseJOSEPresentation(token.(string)); err != nil {
			return nil, fmt.Errorf("the SDK cannot parse back this presentation: %w", err)
		}
	}

	return e, e.executeOptions(opts...)
}

// ParseJOSEPresentation parses a W3C vc-jose-cose (vp+jwt or vp+sd-jwt) token.
// A vp+sd-jwt is checked on its payload once the disclosures are put back
// (RFC 9901 §7.1), so a claim made disclosable is absent when its disclosure
// is not sent, which anyone forwarding the token can do unless WithKBJWT is
// checked. A caller that needs exp, nbf, validFrom or validUntil checks it is
// present (RFC 9901 §9.7), with ExtractField.
func ParseJOSEPresentation(rawJWT string, opts ...PresentationOpt) (*JOSEPresentation, error) {
	rawJWT = strings.TrimSpace(strings.Trim(rawJWT, "\""))

	// A tilde means disclosures follow the signature (RFC 9901 §4).
	// jose/sdjwt.Split reads the combined form, a trailing KB-JWT included,
	// which executeOptions refuses unless WithKBJWT asks for it.
	var issuerJWT string
	var disclosures []string
	var parsedKBJWT string
	combinedSD := strings.Contains(rawJWT, "~")
	if combinedSD {
		var sErr error
		issuerJWT, disclosures, parsedKBJWT, sErr = josesdjwt.Split(rawJWT)
		if sErr != nil {
			return nil, fmt.Errorf("failed to parse SD-JWT presentation: %w", sErr)
		}
	} else {
		if !isJWTPresentation(rawJWT) {
			return nil, fmt.Errorf("invalid JWT format")
		}
		issuerJWT = rawJWT
	}

	parts := strings.Split(issuerJWT, ".")
	headerEncoded := parts[0]
	payloadEncoded := parts[1]
	signature := ""
	if len(parts) == 3 {
		signature = parts[2]
	}

	// Read by module jose's rules: over 64 KiB, a duplicate key, invalid
	// UTF-8 or trailing data is refused, as jose/jws.Verify refuses it.
	headerMap, err := jwtutil.DecodeHeaderSegment(headerEncoded)
	if err != nil {
		return nil, fmt.Errorf("failed to decode header: %w", err)
	}
	typ, _ := headerMap["typ"].(string)
	if !isJOSEPresentationTyp(typ) {
		return nil, fmt.Errorf("invalid typ header for JOSEPresentation: got %.64q, want %q or %q",
			typ, TypeVPJWT, TypeVPSDJWT)
	}
	// The media type says how the token was secured. A vp+jwt is a plain JWS
	// (vc-jose-cose §3.1.2), so _sd or _sd_alg in its payload are claims like
	// any other (RFC 7519 §4); only disclosures after the signature contradict
	// it. A vp+sd-jwt ends in "~" (RFC 9901 §4).
	declaredSD := (jws.Header{"typ": typ}).TypIs(TypeVPSDJWT)
	if !declaredSD && combinedSD {
		return nil, fmt.Errorf("typ %.64q does not match the SD-JWT format", typ)
	}
	if declaredSD && !combinedSD {
		return nil, fmt.Errorf("failed to parse SD-JWT presentation: %w: a %s token ends in \"~\" (RFC 9901 §4)", jose.ErrMalformed, TypeVPSDJWT)
	}

	payloadBytes, err := jose.DecodeSegment(payloadEncoded)
	if err != nil {
		return nil, fmt.Errorf("failed to decode payload: %w", err)
	}

	payloadMap, err := jwtutil.DecodeJSONObject(payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
	}

	// Per W3C vc-jose-cose Section 1.1.2.1:
	// "The JWT Claim Names vc and vp MUST NOT be present in any JWT Claims Set"
	if _, hasVC := payloadMap["vc"]; hasVC {
		return nil, fmt.Errorf("invalid vc-jose-cose: 'vc' claim MUST NOT be present in payload")
	}
	if _, hasVP := payloadMap["vp"]; hasVP {
		return nil, fmt.Errorf("invalid vc-jose-cose: 'vp' claim MUST NOT be present in payload")
	}

	// The disclosures are put back by sdjwt.Reconstruct and every later check
	// reads the result (RFC 9901 §7.1), except for vpSignedReadClaims, which
	// the proof and KB-JWT checks read from the signed payload, so none of
	// them may hold concealed parts or come from a disclosure (sdclaims).
	vpMap := payloadMap
	if declaredSD {
		if err := sdclaims.RequireNotConcealed(payloadMap, vpSignedReadClaims); err != nil {
			return nil, fmt.Errorf("invalid %s payload: %w", TypeVPSDJWT, err)
		}
		recreated, rErr := sdjwt.Reconstruct(payloadMap, disclosures, true)
		if rErr != nil {
			return nil, fmt.Errorf("failed to reconstruct SD-JWT payload: %w", rErr)
		}
		if err := sdclaims.RequireSigned(payloadMap, recreated, vpSignedReadClaims); err != nil {
			return nil, fmt.Errorf("invalid %s payload: %w", TypeVPSDJWT, err)
		}
		vpMap = recreated
	}

	// Both checks run unconditionally. They decide whether this payload is a
	// well-formed vp+jwt at all, which is not something to gate behind
	// WithVCValidation — that option asks for the embedded credentials to be
	// verified, a different and far more expensive question.
	if err := requireJOSEPresentation(PresentationData(vpMap)); err != nil {
		return nil, err
	}
	if err := refuseEmptyCredentialList(PresentationData(vpMap)); err != nil {
		return nil, err
	}
	if err := requireEnvelopedCredentials(PresentationData(vpMap)); err != nil {
		return nil, err
	}

	signingInput := headerEncoded + "." + payloadEncoded

	e := &JOSEPresentation{
		signingInput: signingInput,
		payloadData:  PresentationData(vpMap),
		signature:    signature,
		disclosures:  disclosures,
		disclosable:  declaredSD,
		kbJWT:        parsedKBJWT,
	}

	return e, e.executeOptions(opts...)
}

// TypeVPJWT is the media type vc-jose-cose gives a presentation secured with
// JWS, named by the typ header. The full "application/" spelling means the same
// and is accepted when reading.
const TypeVPJWT = "vp+jwt"

// TypeVPSDJWT is the media type vc-jose-cose gives a presentation secured
// with SD-JWT, named by the typ header.
const TypeVPSDJWT = "vp+sd-jwt"

// vpSecuredClaims are the presentation properties NewJOSEPresentation
// refuses to make selectively disclosable. vc-jose-cose asks, for
// presentations secured with SD-JWT, that "properties necessary for the
// validation and verification" not be selectively disclosable and names
// @context, type, credentialStatus, credentialSchema and relatedResource;
// RFC 9901 §9.7 adds iss, aud, exp, nbf and cnf. holder,
// verifiableCredential, nonce (the challenge), the validity window and iat
// (the signing time a key revocation is compared against) are what this
// SDK's checks read; §9.7 lets the list hold claims beyond its own. Both
// sources ask this of the signer, which for a vp+sd-jwt is the holder.
var vpSecuredClaims = []string{
	"@context", "type", "holder", "verifiableCredential",
	"credentialStatus", "credentialSchema", "relatedResource",
	"iss", "aud", "exp", "nbf", "cnf", "nonce", "iat",
	"validFrom", "validUntil",
}

// vpSignedReadClaims are the claims of a vp+sd-jwt that a parsed token may
// not take from a disclosure. The proof check reads type (the proof purpose)
// and holder and iss (the signer) from the signed payload, and the KB-JWT
// check reads cnf there; a disclosed value would be what a consumer reads,
// unchecked. Refusing them is this SDK's policy as a verifier: RFC 9901
// §7.1 reconstructs any disclosed claim, and §9.7 and vc-jose-cose §3.2.2
// bind the signer. The other vpSecuredClaims are read after
// reconstruction, as §7.1 step 6 does: a disclosed one is checked like a
// signed one, and a withheld one is absent, which each check handles (a
// missing nonce fails an expected challenge, a missing aud an expected
// domain). iat is the exception: the revocation check reads it from the
// signed payload, so a disclosed iat counts as missing there, which can
// only refuse a presentation, never admit one.
var vpSignedReadClaims = []string{"type", "holder", "iss", "cnf"}

// requireSecuredClaimsSigned refuses a presentation being built whose
// disclosures would supply one of vpSecuredClaims or conceal part of one.
func requireSecuredClaimsSigned(signed map[string]interface{}, disclosures []string) error {
	if err := sdclaims.RequireNotConcealed(signed, vpSecuredClaims); err != nil {
		return fmt.Errorf("invalid %s payload: %w", TypeVPSDJWT, err)
	}
	recreated, err := sdjwt.Reconstruct(signed, disclosures, true)
	if err != nil {
		return fmt.Errorf("failed to reconstruct SD-JWT payload: %w", err)
	}
	if err := sdclaims.RequireSigned(signed, recreated, vpSecuredClaims); err != nil {
		return fmt.Errorf("invalid %s payload: %w", TypeVPSDJWT, err)
	}
	return nil
}

// TypeJOSE is what GetType reports for a presentation secured with
// vc-jose-cose. Exported for the same reason as its credential counterpart:
// consumers branch on the value.
const TypeJOSE = "JOSE"

// typeVerifiablePresentation is the type every presentation names, whatever else
// it adds alongside.
const typeVerifiablePresentation = "VerifiablePresentation"

// isJOSEPresentationTyp reports whether typ names a presentation secured the
// way vc-jose-cose defines. The comparison is case-insensitive and treats a
// value without "/" as "application/" + value, per RFC 7515 section 4.1.9.
//
// jwt.purposeFromTyp has to recognise every value accepted here, or a token this
// function routes would have its kind decided by its own payload. Adding one
// means adding it there.
func isJOSEPresentationTyp(typ string) bool {
	h := jws.Header{"typ": typ}
	return h.TypIs(TypeVPJWT) || h.TypIs(TypeVPSDJWT)
}

// requireJOSEPresentation checks the payload really is the VC 2.0 presentation
// its vp+jwt media type claims.
//
// A signature proves who produced the bytes, not what the bytes are, and
// vc-jose-cose § Validation requires the document handed back after verification
// to be a well-formed VCDM 2.0 document. Without this a payload of
// {"holder": "did:..."} — no @context, no type — verified to nil and was returned
// as a presentation, and a VC 1.1 document could be signed under a 2.0 label.
// The credential side has had requireJOSECredential all along; this is its
// counterpart.
func requireJOSEPresentation(m PresentationData) error {
	if first := vcdm.FirstContext(m["@context"]); first != vcdm.ContextV2 {
		return fmt.Errorf("%s payload must name %q first in @context, got %.64q",
			TypeVPJWT, vcdm.ContextV2, first)
	}
	if !vcdm.HasType(m["type"], typeVerifiablePresentation) {
		return fmt.Errorf("%s payload must have type %s", TypeVPJWT, typeVerifiablePresentation)
	}

	return nil
}

// requireEnvelopedCredentials holds the credentials inside a vp+jwt to
// vc-jose-cose § 3.1.2: "Verifiable Credentials secured in verifiable
// presentations MUST use the Enveloped Verifiable Credential type".
//
// NewJOSEPresentation already envelopes what it carries and refuses a Data
// Integrity credential outright, but nothing checked the other direction: a bare
// vc+jwt string, or a bare JSON-LD credential object, verified to nil inside a
// vp+jwt. Both lose the data: URL that tells an outside verifier which mechanism
// secured the token, leaving it to guess.
//
// This cannot live in verifyCredentials, which the VP-JWT 1.1 and JSON-LD paths
// share: those carry their credentials bare, and legitimately so.
func requireEnvelopedCredentials(m PresentationData) error {
	// VCDM 2.0 lets verifiableCredential be a single value, not only an array.
	// Reading it as []interface{} and returning nil on a failed assertion folded
	// "no credentials" together with "one credential, unwrapped", so the same bare
	// credential was refused inside brackets and accepted without them.
	var items []interface{}
	switch v := m["verifiableCredential"].(type) {
	case nil:
		return nil // No credentials to hold to anything.
	case []interface{}:
		items = v
	default:
		items = []interface{}{v}
	}

	for i, item := range items {
		entry, ok := item.(map[string]interface{})
		if !ok || !vcdm.HasType(entry["type"], vc.TypeEnvelopedVC) {
			return fmt.Errorf(
				"credential at index %d must be an %s; a %s carries credentials enveloped, not bare",
				i, vc.TypeEnvelopedVC, TypeVPJWT)
		}
		if _, err := vcdm.OpenEnvelope(entry); err != nil {
			return fmt.Errorf("credential at index %d: %w", i, err)
		}
	}

	return nil
}

// envelopeMediaType names the scheme that secured a token, for the data: URL an
// EnvelopedVerifiableCredential carries: disclosures make it an SD-JWT, which
// the spec envelopes under its own media type. Labelling an SD-JWT as vc+jwt
// would tell an outside verifier to parse it as plain JWS, which fails on the
// disclosures trailing the signature.
//
// An unsigned token is refused here rather than enveloped under a label it has
// not earned.
func envelopeMediaType(token string) (string, error) {
	base := token
	if i := strings.IndexByte(base, '~'); i >= 0 {
		base = base[:i]
	}
	if parts := strings.Split(base, "."); len(parts) != 3 || parts[2] == "" {
		return "", fmt.Errorf("credential is not signed; sign it before putting it in a presentation")
	}
	if sdjwt.IsSDJWT(token) {
		return vc.TypeVCSDJWT, nil
	}

	return vc.TypeVCJWT, nil
}

// Deprecated: prefer AddProofByProvider with a signer provider; this legacy signing helper may be removed in a future release.
func (j *JOSEPresentation) AddProof(priv string, opts ...PresentationOpt) error {
	defaultSigner, err := signer.NewDefaultProvider(priv)
	if err != nil {
		return fmt.Errorf("failed to create default signer: %w", err)
	}
	return j.AddProofByProvider(defaultSigner, opts...)
}

func (j *JOSEPresentation) AddProofByProvider(signerProvider signer.SignerProvider, opts ...PresentationOpt) error {
	if signerProvider == nil {
		return fmt.Errorf("signer provider cannot be nil")
	}

	options := getOptions(opts...)
	if err := rejectBuildTimeOptions(options, false); err != nil {
		return err
	}
	if err := refuseOverwrite(j.signature, options); err != nil {
		return err
	}
	payload, signingInput, err := j.pendingChallengeDomain(options)
	if err != nil {
		return err
	}

	// Sign checks the 64-byte r||s shape and verifies the signature against
	// the key the header names, so a signer that does not hold that key fails
	// here instead of at the verifier.
	signature, err := j.signingKey.Sign(signingInput, signerProvider)
	if err != nil {
		return err
	}

	// Commit only once there is a signature to commit, and undo it if the
	// options reject what was produced, so a failed call leaves the
	// presentation exactly as it found it. Challenge and domain rewrite the
	// payload, so three fields move together and a rollback is unavoidable here.
	prevPayload, prevInput, prevSignature := j.payloadData, j.signingInput, j.signature
	j.payloadData, j.signingInput, j.signature = payload, signingInput, signature
	if err := j.executeOptions(signingOptions(opts)...); err != nil {
		j.payloadData, j.signingInput, j.signature = prevPayload, prevInput, prevSignature
		return err
	}

	return nil
}

// AddCustomProof attaches a signature produced outside the SDK over
// GetSigningInput, for a key the process never holds — an HSM, a wallet. Without
// it a vp+jwt presentation could only be signed by handing the key to the SDK,
// which locked those callers out of the format entirely.
//
// Challenge and domain cannot be applied here: the signature already covers the
// signing input, so rewriting the payload would invalidate it. Pass them to
// NewJOSEPresentation before GetSigningInput.
//
// A high-S signature is attached as its low-S twin (s replaced by n-s): both
// verify, and one form keeps one Hash().
func (j *JOSEPresentation) AddCustomProof(proof *dto.Proof, opts ...PresentationOpt) error {
	if proof == nil {
		return fmt.Errorf("proof cannot be nil")
	}
	if len(proof.Signature) == 0 {
		return fmt.Errorf("proof signature cannot be empty")
	}
	options := getOptions(opts...)
	if err := rejectBuildTimeOptions(options, true); err != nil {
		return err
	}
	if err := refuseOverwrite(j.signature, options); err != nil {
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

// GetSigningInput returns the bytes a signature must cover: base64url(header) +
// "." + base64url(payload). Pair it with AddCustomProof to sign outside the SDK,
// where the key cannot leave an HSM or a wallet. Not deprecated — this is the
// only path for a key the process never holds.
func (j *JOSEPresentation) GetSigningInput() ([]byte, error) {
	return []byte(j.signingInput), nil
}

func (j *JOSEPresentation) Verify(opts ...PresentationOpt) error {
	opts = append(verifyOptions(opts), WithVerifyProof())
	return j.executeOptions(opts...)
}

func (j *JOSEPresentation) Serialize() (any, error) {
	if j.signature == "" {
		return j.signingInput, nil
	}
	token := j.signingInput + "." + j.signature
	if j.disclosable {
		// <issuerJWT>~<D.1>~…~<D.N>~, then the KB-JWT if any (RFC 9901 §4).
		token = sdjwt.BuildSDJWTPresentation(token, j.disclosures) + j.kbJWT
	}
	return token, nil
}

// DecodedDisclosures reports which fields this token still discloses, decoded
// from the salted arrays that travel after the signature.
func (j *JOSEPresentation) DecodedDisclosures() ([]sdjwt.DecodedDisclosure, error) {
	return sdjwt.DecodeDisclosures(j.disclosures)
}

// Present returns the same presentation carrying only selectedDisclosures,
// which is how a holder reveals a subset. The signed JWT is untouched.
func (j *JOSEPresentation) Present(selectedDisclosures []string) (*JOSEPresentation, error) {
	if j.signature == "" {
		return nil, fmt.Errorf("cannot present an unsigned presentation")
	}
	if !j.disclosable {
		return nil, fmt.Errorf("presentation carries no disclosures; nothing to present selectively")
	}
	token := sdjwt.BuildSDJWTPresentation(j.signingInput+"."+j.signature, selectedDisclosures)
	return ParseJOSEPresentation(token)
}

func (j *JOSEPresentation) Hash() (string, error) {
	if j.signature == "" {
		return "", fmt.Errorf("presentation must be signed before hashing")
	}

	serialized, err := j.Serialize()
	if err != nil {
		return "", fmt.Errorf("failed to serialize presentation: %w", err)
	}

	jwtStr, ok := serialized.(string)
	if !ok {
		return "", fmt.Errorf("unexpected serialized presentation type %T", serialized)
	}

	hash := sha256.Sum256([]byte(jwtStr))
	return hex.EncodeToString(hash[:]), nil
}

func (j *JOSEPresentation) GetContents() ([]byte, error) {
	return (*jsonmap.JSONMap)(&j.payloadData).ToJSON()
}

func (j *JOSEPresentation) GetType() string {
	return TypeJOSE
}

func (j *JOSEPresentation) ExtractField(path string) any {
	if j.payloadData == nil {
		return nil
	}
	return extractFieldFromMap(j.payloadData, path)
}

func (j *JOSEPresentation) executeOptions(opts ...PresentationOpt) error {
	options := getOptions(opts...)

	// RFC 9901 §7.3 step 1: whether Key Binding is checked is the verifier's
	// policy, WithKBJWT, never whether the token carries a KB-JWT. Without it
	// the SDK takes the verifier to expect an SD-JWT, whose final component is
	// empty (§4), and refuses the KB-JWT rather than accept it unchecked; §7.3
	// would allow accepting it, so this is SDK policy. Parsing alone does not
	// verify: a parsed token keeps its KB-JWT for Verify(WithKBJWT).
	if j.kbJWT != "" && !options.requireKB && options.isVerifyProof {
		return fmt.Errorf("presentation verification failed: the SD-JWT carries a key binding JWT and WithKBJWT was not given; pass WithKBJWT to check it, or present without it")
	}
	if options.requireKB {
		if err := options.kbParams().Check(); err != nil {
			return fmt.Errorf("presentation verification failed: %w", err)
		}
	}

	if err := checkCredentialCount(j.payloadData, options); err != nil {
		return fmt.Errorf("presentation verification failed: %w", err)
	}

	// The holder's proof first, then the enclosed credentials: each credential
	// costs a DID resolution and a proof check, so a presentation the holder's
	// own proof refuses costs none.
	if options.isVerifyProof {
		// Built from the fields rather than through Serialize, which returns
		// any and so needs a type assertion back — and which returns the
		// unsigned two-segment input when there is no signature, leaving
		// VerifyJWT to report "invalid JWT format" about a presentation whose
		// only problem is that nobody signed it.
		if j.signature == "" {
			return fmt.Errorf("presentation verification failed: presentation is not signed")
		}

		verifier := jwt.NewJWTVerifier(options.resolver)
		if err := verifier.VerifyJWT(j.signingInput + "." + j.signature); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
		// exp and nbf bound the signature, not the presentation, so they
		// belong to this check and not to the optional expiry check on the
		// document's dates (vcdm.CheckValidity).
		if err := jwtutil.CheckTimeClaims(j.payloadData, options.leeway); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
		if err := j.checkChallengeAndDomain(options); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
	}

	// KB-JWT verification, after the presentation's JWT is verified, as RFC
	// 9901 §7.3 step 5 specifies.
	if options.requireKB {
		if err := kbjwt.Verify("presentation", j.signingInput, j.signature, j.disclosures, j.kbJWT, options.kbParams()); err != nil {
			return fmt.Errorf("presentation verification failed: %w", err)
		}
	}

	if options.isValidateVC {
		if err := verifyCredentials(j.payloadData, options); err != nil {
			return fmt.Errorf("presentation verification failed: verify credentials: %w", err)
		}
	}

	if options.isCheckExpiration {
		if err := checkExpiration(j.payloadData, options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
	}

	return nil
}

// pendingChallengeDomain returns the payload and signing input that this call's
// challenge and domain would produce, WITHOUT writing them into j.
//
// Both go into the signed bytes, so they have to be applied before signing — but
// applying them to j directly meant a signing failure left them behind, and the
// next call, asking for neither, signed the previous attempt's nonce and aud
// into a presentation addressed to a verifier the caller never named. The
// caller commits the result only once signing has succeeded.
func (j *JOSEPresentation) pendingChallengeDomain(options *presentationOptions) (PresentationData, string, error) {
	if options.challenge == "" && options.domain == "" {
		return j.payloadData, j.signingInput, nil
	}
	if j.payloadData == nil {
		return nil, "", fmt.Errorf("presentation has no payload data to update")
	}

	payload := make(PresentationData, len(j.payloadData)+2)
	for k, v := range j.payloadData {
		payload[k] = v
	}
	if options.challenge != "" {
		payload["nonce"] = options.challenge
	}
	if options.domain != "" {
		payload["aud"] = options.domain
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, "", fmt.Errorf("failed to marshal payload: %w", err)
	}
	header, _, _ := strings.Cut(j.signingInput, ".")
	return payload, header + "." + base64.RawURLEncoding.EncodeToString(payloadJSON), nil
}

func (j *JOSEPresentation) checkChallengeAndDomain(options *presentationOptions) error {
	if options.expectedChallenge != "" {
		nonce, _ := j.payloadData["nonce"].(string)
		if nonce != options.expectedChallenge {
			return fmt.Errorf("nonce %.64q does not match expected challenge %q", nonce, options.expectedChallenge)
		}
	}
	return checkAudience(j.payloadData["aud"], options)
}
