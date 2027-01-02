package vp

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/sdjwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/joseenv"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/sdclaims"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// JOSEPresentation implements W3C VC 2.0 Securing Verifiable Presentations using JOSE (vc-jose-cose).
// In vc-jose-cose, the unsecured Verifiable Presentation is the unencoded JWS payload (flat,
// without the legacy "vp" wrapper claim), and the header carries typ: "vp+jwt".
type JOSEPresentation struct {
	keptLoader
	tok         joseenv.Token    // the token as signed, or to be signed
	payloadData PresentationData // Unsecured VP as PresentationData, disclosures put back
	signingKey  jwt.SigningKey   // Verification method the header names; zero for a parsed presentation
}

// presentationProfile is what joseenv needs to read and build a vc-jose-cose
// presentation. typ names the securing mechanism: vp+jwt for JWS
// (vc-jose-cose §3.1.2) and vp+sd-jwt for SD-JWT (§3.2.2).
var presentationProfile = joseenv.Profile{
	Kind:         "presentation",
	TypeName:     "JOSEPresentation",
	PlainTyp:     TypeVPJWT,
	SDTyp:        TypeVPSDJWT,
	SignedClaims: vpSignedReadClaims,
}

var _ Presentation = (*JOSEPresentation)(nil)

// NewJOSEPresentation creates a new Verifiable Presentation secured with JOSE per W3C vc-jose-cose.
//
// The presentation is expanded as JSON-LD, so a context the SDK does not bundle
// needs WithContextLoader.
func NewJOSEPresentation(vpc PresentationContents, opts ...PresentationOpt) (*JOSEPresentation, error) {
	options, err := checkOptions(opts, optrules.Build, optrules.JOSE)
	if err != nil {
		return nil, err
	}
	// Ensure W3C VC 2.0 context is present if no context specified
	if len(vpc.Context) == 0 {
		vpc.Context = []interface{}{"https://www.w3.org/ns/credentials/v2"}
	}

	payloadData, err := serializePresentationFields(&vpc)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize presentation contents: %w", err)
	}

	// Refuse before signing what ParseJOSEPresentation would refuse after. The
	// caller's own @context survives the default above, so a v1 document used to
	// be signed under a vp+jwt label with nothing objecting.
	if err := requireV2Presentation(payloadData, TypeVPJWT); err != nil {
		return nil, err
	}

	// Embedded credentials become EnvelopedVerifiableCredential entries, which
	// vc-jose-cose requires ("Verifiable Credentials secured in verifiable
	// presentations MUST use the Enveloped Verifiable Credential type"). Data
	// Integrity secures the document from the inside, so there is nothing to
	// envelope and no media type for it; those belong in a JSON presentation.
	err = carryCredentials(payloadData, vpc.VerifiableCredentials, func(creds []vc.Credential) ([]interface{}, error) {
		return envelopeCredentials(creds, TypeVPJWT)
	})
	if err != nil {
		return nil, fmt.Errorf("failed to serialize presentation contents: %w", err)
	}

	// The whole presentation is checked here, before any member is concealed.
	kept := keptLoader{options.contextLoader}
	jsonld := options.pinToSign()
	if err := requireConformingJOSE(payloadData, true, jsonld); err != nil {
		return nil, err
	}

	maps.Copy(payloadData, challengeDomainClaims(options))

	// iat is the issuance time of the signature (VC-JOSE-COSE §3.1.3), a
	// different fact from validFrom.
	jwtutil.SetIssuedAt(payloadData, time.Now())

	// Selective disclosure (vp+sd-jwt): the named fields become digests and
	// their values disclosures. The holder signs a vp+sd-jwt, so Seal checks
	// the signer's duty not to make vpSecuredClaims disclosable, after the
	// parser's own rules, and refuses top-level concealment as the credential
	// builder does (joseenv.RequireNoRootDigests).
	var disclosures []string
	disclosable := len(options.sdSelectivePaths) > 0
	if disclosable {
		result, bErr := sdjwt.BuildDisclosures(sdjwt.BuildDisclosuresInput{
			VC:             payloadData,
			SelectivePaths: options.sdSelectivePaths,
			HashAlgorithm:  options.sdAlg,
		})
		if bErr != nil {
			return nil, fmt.Errorf("failed to build SD-JWT disclosures: %w", bErr)
		}
		payloadData = PresentationData(result.ProcessedVC)
		disclosures = result.Disclosures
	}

	// The parser's rules run on the bytes that will be signed before the DID
	// is resolved. The key is kept: every signing path checks the signature
	// it is handed against it, so a signature made by another key fails here
	// rather than at whoever receives the presentation.
	tok, signingKey, err := presentationProfile.Seal(
		joseenv.Unsigned{Payload: payloadData, SD: disclosable, Disclosures: disclosures},
		options.verificationMethodKey,
		func(placeholder string) error {
			_, err := ParseJOSEPresentation(placeholder)
			return err
		},
		func() error {
			if !disclosable {
				return nil
			}
			if _, err := presentationProfile.Reconstruct(payloadData, disclosures, vpSecuredClaims); err != nil {
				return err
			}
			return joseenv.RequireNoRootDigests("presentation", payloadData, disclosures)
		},
		func() (jwt.SigningKey, error) {
			if err := requireHolderOrKeyURL(vpc.Holder, options.verificationMethodKey); err != nil {
				return jwt.SigningKey{}, err
			}
			return jwt.ResolveJOSESigningKey(context.Background(), vpc.Holder,
				"authentication", options.verificationMethodKey, options.resolver)
		})
	if err != nil {
		return nil, err
	}
	e := &JOSEPresentation{keptLoader: kept, tok: tok, payloadData: payloadData, signingKey: signingKey}
	return e, e.executeOptions(handDown(opts, jsonld)...)
}

// ParseJOSEPresentation parses a W3C vc-jose-cose (vp+jwt or vp+sd-jwt) token.
// A vp+sd-jwt is checked on its payload once the disclosures are put back
// (RFC 9901 §7.1), so a claim made disclosable is absent when its disclosure
// is not sent, which anyone forwarding the token can do unless WithKBJWT is
// checked. While a root digest is undisclosed, WithVerifyProof refuses a
// presentation lacking exp, nbf or aud, or both holder and iss,
// WithRequireHolderMatch one lacking holder, WithCheckExpiration one lacking any
// of validFrom, validUntil, issuanceDate and expirationDate, whatever its
// @context, and WithVCValidation one lacking verifiableCredential. RFC 9901 §9.7
// leaves it to the verifier which claims it needs; it lists iss but not holder,
// which this SDK counts by its own rule. A claim the token never had otherwise
// reads as absent, and a caller that needs it checks with ExtractField.
func ParseJOSEPresentation(rawJWT string, opts ...PresentationOpt) (*JOSEPresentation, error) {
	options, err := checkOptions(opts, optrules.Verify, optrules.JOSE)
	if err != nil {
		return nil, err
	}
	tok, claims, err := joseenv.Open(rawJWT, presentationProfile)
	if err != nil {
		return nil, err
	}
	// These decide whether the payload is a well-formed presentation at all,
	// so they are not gated behind WithVCValidation, which asks for the
	// embedded credentials to be verified, a far more expensive question.
	vpMap := PresentationData(claims)
	if err := requireV2Presentation(vpMap, TypeVPJWT); err != nil {
		return nil, err
	}
	if err := checkCredentialMember(vpMap); err != nil {
		return nil, err
	}
	if err := requireEnvelopedCredentials(vpMap, TypeVPJWT); err != nil {
		return nil, err
	}
	// A KB-JWT is kept for Verify(WithKBJWT).
	e := &JOSEPresentation{keptLoader: keptLoader{options.contextLoader}, tok: tok, payloadData: vpMap}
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
// refuses to make selectively disclosable: the ones vc-jose-cose §3.2.2 and
// RFC 9901 §9.7 name; the ones this SDK's checks read, holder,
// verifiableCredential, nonce (the challenge) and the validity window; and
// iat, the issuance time of the signature (VC-JOSE-COSE §3.1.3). §9.7 lets the
// list hold claims beyond its own. Both sources ask this of the signer,
// which for a vp+sd-jwt is the holder.
var vpSecuredClaims = slices.Concat(sdclaims.VCJOSECOSEClaims, sdclaims.SecurityCriticalClaims, []string{
	"holder", "verifiableCredential", "nonce", "iat", "validFrom", "validUntil",
})

// vpSignedReadClaims are the claims of a vp+sd-jwt that a parsed token may
// not take from a disclosure. The proof check reads type (the proof purpose)
// and holder and iss (the signer) from the signed payload, and the KB-JWT
// check reads cnf there; a disclosed value would be what a consumer reads,
// unchecked. Refusing them is this SDK's policy as a verifier: RFC 9901
// §7.1 reconstructs any disclosed claim, and §9.7 and vc-jose-cose §3.2.2
// bind the signer. The other vpSecuredClaims are read after
// reconstruction, as §7.1 step 6 does: a disclosed one is checked like a
// signed one. A withheld one is absent: a missing nonce fails an expected
// challenge and a missing aud an expected domain, and the claims a check
// passes without (exp, nbf, aud, holder, iss, the validity pairs,
// verifiableCredential) are refused while a root digest is undisclosed (requireClaimsNotWithheld). cnf is
// not among those: see kbjwt.Policy.Admit. A signed iat is only
// checked to be a NumericDate and compared with no time: the key is judged at
// the time of verifying.
var vpSignedReadClaims = []string{"type", "holder", "iss", "cnf"}

// TypeJOSE is what GetType reports for a presentation secured with
// vc-jose-cose. Exported for the same reason as its credential counterpart:
// consumers branch on the value.
const TypeJOSE = "JOSE"

// isJOSEPresentationTyp reports whether typ names a presentation secured the
// way vc-jose-cose defines: the routers ask the same Profile that Open checks.
//
// jwt.purposeFromTyp has to recognise every value accepted here, or a token this
// function routes would have its kind decided by its own payload. Adding one
// means adding it there.
func isJOSEPresentationTyp(typ string) bool {
	return presentationProfile.Accepts(typ)
}

// requireV2Presentation checks the payload really is the VC 2.0 presentation
// its media type, presentationType (vp+jwt or vp+cose), claims.
//
// A signature proves who produced the bytes, not what the bytes are, and
// vc-jose-cose § Validation requires the document handed back after verification
// to be a well-formed VCDM 2.0 document. Without this a payload of
// {"holder": "did:..."} — no @context, no type — verified to nil and was returned
// as a presentation, and a VC 1.1 document could be signed under a 2.0 label.
// The credential side has had requireJOSECredential all along; this is its
// counterpart.
func requireV2Presentation(m PresentationData, presentationType string) error {
	if !vcdm.StartsWithV2(m["@context"]) {
		return fmt.Errorf("%s payload must name %q first in @context, got %.64q: %w",
			presentationType, vcdm.ContextV2, vcdm.FirstContext(m["@context"]), ErrNonConformingDocument)
	}
	return vcdm.RequirePresentationType(m["type"])
}

// requireEnvelopedCredentials holds the credentials inside a vp+jwt or a
// vp+cose (presentationType names it in errors) to vc-jose-cose § 3.1.2:
// "Verifiable Credentials secured in verifiable presentations MUST use the
// Enveloped Verifiable Credential type".
//
// NewJOSEPresentation already envelopes what it carries and refuses a Data
// Integrity credential outright, but nothing checked the other direction: a bare
// vc+jwt string, or a bare JSON-LD credential object, verified to nil inside a
// vp+jwt. Both lose the data: URL that tells an outside verifier which mechanism
// secured the token, leaving it to guess.
//
// This cannot live in verifyCredentials, which the VP-JWT 1.1 and JSON-LD paths
// share: those carry their credentials bare, and legitimately so.
func requireEnvelopedCredentials(m PresentationData, presentationType string) error {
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
				"credential at index %d must be an %s; a %s carries credentials enveloped, not bare: %w",
				i, vc.TypeEnvelopedVC, presentationType, vcdm.ErrNonConformingDocument)
		}
		if _, _, err := vcdm.OpenEnvelope(entry); err != nil {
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
	if err := requireSignedToken(token); err != nil {
		return "", err
	}
	if sdjwt.IsSDJWT(token) {
		return vc.TypeVCSDJWT, nil
	}

	return vc.TypeVCJWT, nil
}

// requireSignedToken refuses a credential token, a JWS or an SD-JWT, whose
// signature part is empty: every verifier refuses the presentation carrying it.
func requireSignedToken(token string) error {
	jws, _, _ := strings.Cut(token, "~")
	if parts := strings.Split(jws, "."); len(parts) != 3 || parts[2] == "" {
		return fmt.Errorf("credential is not signed; sign it before putting it in a presentation")
	}
	return nil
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
	if j == nil {
		return errNilPresentation
	}
	if signerProvider == nil {
		return fmt.Errorf("signer provider cannot be nil")
	}

	options, err := checkOptions(opts, optrules.Sign, optrules.JOSE)
	if err != nil {
		return err
	}
	if err := refuseOverwrite(j.tok.Signature, options); err != nil {
		return err
	}
	payload, signingInput, err := j.pendingChallengeDomain(options)
	if err != nil {
		return err
	}

	// The challenge and domain change nothing these checks read, so they run on
	// the presentation as it is, before the signer does, as on the VC 1.1 JWT.
	if err := j.executeOptions(signingOptions(j.with(opts))...); err != nil {
		return err
	}

	// Sign checks the 64-byte r||s shape and verifies the signature against
	// the key the header names, so a signer that does not hold that key fails
	// here instead of at the verifier.
	signature, err := j.signingKey.Sign(signingInput, signerProvider)
	if err != nil {
		return err
	}

	// Commit only once there is a signature to commit, so a failed call leaves
	// the presentation exactly as it found it.
	j.payloadData, j.tok.SigningInput, j.tok.Signature = payload, signingInput, signature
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
// verify, and the SDK writes one form.
func (j *JOSEPresentation) AddCustomProof(proof *dto.Proof, opts ...PresentationOpt) error {
	if j == nil {
		return errNilPresentation
	}
	if proof == nil {
		return fmt.Errorf("proof cannot be nil")
	}
	if len(proof.Signature) == 0 {
		return fmt.Errorf("proof signature cannot be empty")
	}
	options, err := checkOptions(opts, optrules.Attach, optrules.JOSE)
	if err != nil {
		return err
	}
	if err := refuseOverwrite(j.tok.Signature, options); err != nil {
		return err
	}
	if err := j.executeOptions(signingOptions(j.with(opts))...); err != nil {
		return err
	}

	signature, err := j.signingKey.Accept(j.tok.SigningInput, proof.Signature)
	if err != nil {
		return err
	}
	j.tok.Signature = signature

	return nil
}

// GetSigningInput returns the bytes a signature must cover: base64url(header) +
// "." + base64url(payload). Pair it with AddCustomProof to sign outside the SDK,
// where the key cannot leave an HSM or a wallet. Not deprecated — this is the
// only path for a key the process never holds.
func (j *JOSEPresentation) GetSigningInput() ([]byte, error) {
	if j == nil {
		return nil, errNilPresentation
	}
	return []byte(j.tok.SigningInput), nil
}

func (j *JOSEPresentation) Verify(opts ...PresentationOpt) error {
	if j == nil {
		return errNilPresentation
	}
	if err := checkVerifyOptions(opts, optrules.JOSE); err != nil {
		return err
	}
	opts = append(verifyOptions(j.with(opts)), WithVerifyProof())
	return j.executeOptions(opts...)
}

func (j *JOSEPresentation) Serialize() (any, error) {
	if j == nil {
		return nil, errNilPresentation
	}
	return j.tok.String(), nil
}

// DecodedDisclosures reports which fields this token still discloses, decoded
// from the salted arrays that travel after the signature.
func (j *JOSEPresentation) DecodedDisclosures() ([]sdjwt.DecodedDisclosure, error) {
	if j == nil {
		return nil, errNilPresentation
	}
	return sdjwt.DecodeDisclosures(j.tok.Disclosures)
}

// Present returns the same presentation carrying only selectedDisclosures,
// which is how a holder reveals a subset. The signed JWT is untouched. As in
// vc's Present, a disclosure nested in a concealed claim needs that claim's
// disclosure selected too (RFC 9901 §7.2, presentation step 2): the refusal
// is a *ParentDisclosureError, whose Missing field lists what to add. A claim
// whose disclosure is selected without those of its concealed children is not
// refused: it is sent without them. A presentation that already carries a
// KB-JWT is refused, as in vc's Present.
func (j *JOSEPresentation) Present(selectedDisclosures []string) (*JOSEPresentation, error) {
	if j == nil {
		return nil, errNilPresentation
	}
	tok, err := j.tok.Present(presentationProfile.Kind, selectedDisclosures)
	if err != nil {
		return nil, err
	}
	return ParseJOSEPresentation(tok.String(), WithContextLoader(j.load))
}

// ErrParentDisclosureNotSelected is what a *ParentDisclosureError unwraps to;
// the same value as vc.ErrParentDisclosureNotSelected.
var ErrParentDisclosureNotSelected = sdjwt.ErrParentDisclosureNotSelected

// ParentDisclosureError is Present's refusal of a selection that holds
// disclosures without the disclosures of the concealed claims they are
// nested in; the same type as vc.ParentDisclosureError.
type ParentDisclosureError = sdjwt.ParentDisclosureError

// Hash is the hex SHA-256 of the signed token without its KB-JWT: the JWS and
// the disclosures it carries, in the order it carries them, each after a "~",
// then the final "~". Adding a KB-JWT leaves it unchanged; presenting fewer
// disclosures, or the same ones in another order, changes it.
func (j *JOSEPresentation) Hash() (string, error) {
	if j == nil {
		return "", errNilPresentation
	}
	return j.tok.Hash(presentationProfile.Kind)
}

func (j *JOSEPresentation) GetContents() ([]byte, error) {
	if j == nil {
		return nil, errNilPresentation
	}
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
	jsonld := options.pinJSONLD()

	// The verifier decides on Key Binding before verifying (RFC 9901 §9.5);
	// kbjwt.Policy.Admit holds the token to that decision before any DID is
	// resolved. Hash and Serialize keep a KB-JWT apart from the SD-JWT.
	if options.isVerifyProof {
		if j.tok.Signature == "" {
			return fmt.Errorf("presentation verification failed: presentation is not signed")
		}
		if err := options.kb.Admit(j.tok); err != nil {
			return fmt.Errorf("presentation verification failed: %w", err)
		}
		if err := requireVerifier(options); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
	}

	if err := checkCredentialCount(j.payloadData, options); err != nil {
		return fmt.Errorf("presentation verification failed: %w", err)
	}
	if err := j.requireClaimsNotWithheld(options); err != nil {
		return fmt.Errorf("presentation verification failed: %w", err)
	}

	if options.isVerifyProof {
		// Built from the fields rather than through Serialize, which returns
		// any and so needs a type assertion back — and which returns the
		// unsigned two-segment input when there is no signature, leaving
		// VerifyJWT to report "invalid JWT format" about a presentation whose
		// only problem is that nobody signed it.

		verifier := jwt.NewJWTVerifier(options.resolver, jwt.WithAcceptKey(options.keyRule.AcceptKey()))
		if err := verifier.VerifyJWT(j.tok.JWS()); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
		if err := checkTokenHolder(j.payloadData, j.payloadData, options); err != nil {
			return fmt.Errorf("presentation verification failed: %w", err)
		}
		// exp and nbf bound the signature, not the presentation, so they
		// belong to this check and not to the optional expiry check on the
		// document's dates (vcdm.CheckValidity).
		if err := jwtutil.CheckTimeClaims(j.payloadData, options.leeway); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
		if err := checkChallengeAndDomain(j.payloadData, options); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
	}

	// KB-JWT verification, after the presentation's JWT is verified, as RFC
	// 9901 §7.3 step 5 specifies.
	if options.kb.Required {
		if err := options.kb.Verify(j.tok); err != nil {
			return fmt.Errorf("presentation verification failed: %w", err)
		}
	}
	// The proof holds, so the document is held to its data model
	// (verifiesConformance). For a vp+sd-jwt the document is the processed
	// payload (RFC 9901 §7.1).
	if options.verifiesConformance() {
		if err := requireConformingJOSE(j.payloadData, false, jsonld); err != nil {
			return fmt.Errorf("presentation verification failed: %w", err)
		}
	}

	return checkAfterProof(j.payloadData, options, "presentation verification failed: verify credentials", nil)
}

// requireClaimsNotWithheld lists the claims the checks about to run read
// from a vp+sd-jwt that pass when absent, and refuses one that may be
// withheld (joseenv.Token.RequireNotWithheld): the proof check reads exp and
// nbf, aud when the verifier names no domain, holder and iss when both are
// missing, since the kid then says who signed, and holder under
// WithRequireHolderMatch, which iss else stands in for; WithCheckExpiration both
// validity pairs (vcdm.ValidityPairs), and the check of the carried
// credentials verifiableCredential, without which it would pass having checked
// none. A withheld nonce needs no entry: an expected challenge already fails
// when it is missing, and so does aud under WithExpectedDomain.
// It does not read cnf: see kbjwt.Policy.Admit.
func (j *JOSEPresentation) requireClaimsNotWithheld(o *presentationOptions) error {
	var read []string
	if o.isVerifyProof {
		read = append(read, "exp", "nbf")
		if o.expectedDomain == "" {
			read = append(read, "aud")
		}
		if namesNoHolder(j.payloadData, j.payloadData) {
			read = append(read, "holder", "iss")
		} else if o.requireHolderMatch {
			read = append(read, "holder")
		}
	}
	if o.isCheckExpiration {
		for _, pair := range vcdm.ValidityPairs {
			read = append(read, pair[0], pair[1])
		}
	}
	if o.isValidateVC {
		read = append(read, "verifiableCredential")
	}
	return j.tok.RequireNotWithheld("presentation", j.payloadData, read)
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
		return j.payloadData, j.tok.SigningInput, nil
	}
	if j.payloadData == nil {
		return nil, "", fmt.Errorf("presentation has no payload data to update")
	}

	set := challengeDomainClaims(options)
	payload := make(PresentationData, len(j.payloadData)+len(set))
	maps.Copy(payload, j.payloadData)
	maps.Copy(payload, set)

	signingInput, err := jwtutil.SetPayloadClaims(j.tok.SigningInput, set)
	if err != nil {
		return nil, "", fmt.Errorf("failed to set nonce and aud: %w", err)
	}
	return payload, signingInput, nil
}
