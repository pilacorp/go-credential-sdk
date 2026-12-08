package vp

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/kbjwt"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// Config holds package configuration.
var config = struct {
	BaseURL string
}{
	BaseURL: "https://api.ndadid.vn/api/v1/did",
}

// Init initializes the package with a base URL.
func Init(baseURL string) {
	if baseURL != "" {
		config.BaseURL = baseURL
	}
}

type Presentation interface {
	Verify(opts ...PresentationOpt) error

	// Serialize returns the presentation in its native format: the token
	// string (JWT, JOSE), the JSON object with proof (JSON), or the COSE_Sign1
	// bytes as a []byte (COSE). GetType names the format.
	Serialize() (any, error)

	GetContents() ([]byte, error)

	GetType() string

	// ExtractField returns a field by dot-notation path, or nil if absent.
	ExtractField(path string) any
}

// PresentationData represents presentation data in JSON format (suitable for both JWT and JSON presentations).
type PresentationData jsonmap.JSONMap

// PresentationContents represents the structured contents of a Presentation.
//
// Context is kept in the order given. When some term is defined by no context,
// VCDM 2.0 §5.2 requires undefined-terms/v2 as the last entry: put it last, and
// a context the SDK adds while signing goes before it.
type PresentationContents struct {
	Context               []interface{}   `json:"context,omitempty"`
	ID                    string          `json:"id,omitempty"`
	Types                 []string        `json:"type,omitempty"`
	Holder                string          `json:"holder,omitempty"`
	ValidFrom             time.Time       `json:"validFrom,omitempty"`  // validFrom; zero when absent
	ValidUntil            time.Time       `json:"validUntil,omitempty"` // validUntil; zero when absent
	VerifiableCredentials []vc.Credential `json:"verifiableCredential,omitempty"`
	// CustomFields are additional presentation-level claims, written when the
	// presentation is built. A key that names a property or JWT claim the SDK
	// writes itself is refused. Parsing does not fill it: read such a claim
	// with ExtractField.
	CustomFields map[string]interface{} `json:"customFields,omitempty"`
}

// ErrAudienceUnbound is returned by Verify when WithRequireAudience is set
// without WithExpectedDomain.
//
// The option asks for the presentation to be bound to this verifier, which
// takes both halves: the claim in the presentation, and the identity of
// whoever is reading it. Checking only that some audience exists checks
// nothing worth having, because a presentation minted for a different verifier
// carries one too. Both data models are held to it — aud on the JWT paths,
// proof.domain on JSON-LD.
var ErrAudienceUnbound = errors.New("WithRequireAudience needs WithExpectedDomain")

// ErrChallengeMismatch is returned by Verify when WithExpectedChallenge is
// set and the presentation's signed challenge differs: the nonce claim on the
// JWT paths, a JwtProof2020 proof included, the payload's nonce on vp+cose,
// proof.challenge on JSON-LD. Use errors.Is to test.
var ErrChallengeMismatch = errors.New("presentation challenge does not match the expected challenge")

// ErrDomainMismatch is returned by Verify when WithExpectedDomain is set and
// the presentation is not bound to it: aud on the JWT paths, a JwtProof2020
// proof included, and on vp+cose; proof.domain on JSON-LD. Use errors.Is to test.
var ErrDomainMismatch = errors.New("presentation domain does not match the expected domain")

// ErrCredentialNotCarried is returned when a JSON presentation is given a
// credential it cannot carry:
//   - an entry that is not a JSON object, such as a token string, at build,
//     signing and verification: VCDM 2.0 §4.13 allows only objects in
//     verifiableCredential, and a Data Integrity proof cannot cover anything
//     else. Verification does not hold a presentation secured only by
//     JwtProof2020 to it, as that proof keeps its VCDM 1.1 reading;
//   - a VC 1.1 JWT (*vc.JWTCredential) at build, however it was obtained:
//     present it with NewJWTPresentation, or issue it as vc+jwt
//     (NewJOSECredential) to carry it as an EnvelopedVerifiableCredential;
//   - an EnvelopedVerifiableCredential under a presentation @context that does
//     not start with the v2 context, at build, parse, signing and
//     verification: an envelope makes it a VCDM 2.0 presentation, whose
//     @context MUST start with the v2 context (VCDM 2.0 §4.3). Beside a v1
//     context the envelope's v2 context also redefines protected terms when
//     the proof canonicalizes, so no proof could be made.
//
// A vc+jwt, vc+sd-jwt or vc+cose credential is not refused: NewJSONPresentation
// carries it as an EnvelopedVerifiableCredential, which is an object.
var ErrCredentialNotCarried = errors.New("credential cannot go in a JSON presentation")

// PresentationOpt configures presentation processing options.
//
// One option type serves constructors, Parse, signing and verification. Where
// an option cannot take effect and dropping it would give the caller something
// other than what they asked for, the call refuses it with
// ErrOptionNotApplicable before doing any work: the kid once a JWT is built,
// what a signature made outside the SDK already covers (kid, challenge,
// domain), the SD-JWT options outside NewJOSEPresentation, the KB-JWT options
// outside verification of a vp+sd-jwt, WithReplaceProof on JSON-LD. Other
// options are still ignored where they do not apply (e.g. WithVerifyProof and
// WithExpected* when signing); refusing them now could break running callers.
// JSON-LD AddProofByProvider applies kid, challenge and domain.
//
// TODO(opts): split into per-operation option sets.
type PresentationOpt func(*presentationOptions)

// presentationOptions holds configuration for presentation processing.
type presentationOptions struct {
	isValidateVC bool
	// vcOpts is forwarded to every embedded credential's Verify when
	// isValidateVC is set; the presentation resolver is prepended.
	vcOpts                  []vc.CredentialOpt
	isVerifyProof           bool
	isCheckExpiration       bool
	leeway                  time.Duration
	didBaseURL              string
	verificationMethodKey   string
	resolver                verificationmethod.ResolverProvider
	proofVerificationMethod string
	// expectedProofPurpose overrides the authentication a VP verifier expects.
	expectedProofPurpose string
	// Signing: written into proof.challenge / proof.domain.
	challenge string
	domain    string
	// Verifying: every checked proof must carry exactly these values.
	expectedChallenge string
	expectedDomain    string
	// requireAudience makes verifying without WithExpectedDomain an error
	// rather than a pass with aud unchecked.
	requireAudience bool
	// Signing: allow a signing call to replace a signature already present.
	replaceProof bool
	// maxProofs caps the proofs a JSON-LD presentation may carry; 0 means no cap.
	maxProofs int
	// maxCredentials caps the credentials a presentation may hold when they
	// are verified; 0 means no cap.
	maxCredentials int
	// jsonldLimits bounds the JSON-LD work Verify lets a document cause.
	jsonldLimits processor.JSONLDLimits
	// SD-JWT options (vp+sd-jwt): paths that become selectively disclosable.
	sdSelectivePaths []string
	sdAlg            string
	// kb is the KB-JWT policy WithKBJWT and its companions set (RFC 9901 §7.3).
	kb kbjwt.Policy
}

// WithExpectedProofPurpose tells Verify to expect this proof purpose instead of
// authentication. Data Integrity 1.0 §4.4 requires the comparison. A
// JwtProof2020 proof has no proofPurpose: its JWT must carry the vp claim,
// which only authentication accepts. An empty purpose leaves the default in
// place.
func WithExpectedProofPurpose(purpose string) PresentationOpt {
	return func(p *presentationOptions) {
		if purpose == "" {
			return
		}
		p.expectedProofPurpose = purpose
	}
}

// diProofPurpose is the purpose a VP verifier compares with proof.proofPurpose.
func (o *presentationOptions) diProofPurpose() string {
	if o.expectedProofPurpose != "" {
		return o.expectedProofPurpose
	}
	return "authentication"
}

// WithProofVerificationMethod restricts proof verification to the single proof
// bound to the given verification method URL. By default all proofs in the set
// must verify; with this option only the selected proof is checked.
func WithProofVerificationMethod(vm string) PresentationOpt {
	return func(p *presentationOptions) {
		p.proofVerificationMethod = vm
	}
}

// WithMaxProofs makes Verify refuse a JSON-LD presentation that carries more
// than n proofs, before its embedded credentials are verified and before any
// DID is resolved. Embedded credentials are verified under their own options:
// pass vc.WithMaxProofs through WithVCValidation to cap their proofs. A JWT
// presentation holds one signature, so the option does not change it.
// JwtProof2020 proofs whose JWT names no kid try at most 16 keys in all across
// the presentation's proof set, whatever this cap. n <= 0 leaves the proof set
// unbounded, which is the default.
func WithMaxProofs(n int) PresentationOpt {
	return func(p *presentationOptions) {
		p.maxProofs = n
	}
}

// ErrTooManyCredentials is returned when a presentation holds more credentials
// than WithMaxCredentials allows. Use errors.Is to test.
var ErrTooManyCredentials = errors.New("too many credentials in the presentation")

// WithMaxCredentials refuses a presentation that holds more than n
// credentials with ErrTooManyCredentials, before the holder's proof is checked,
// any DID is resolved or any credential is parsed as a credential. It applies
// only where the enclosed credentials are verified: Verify unless
// WithSkipVCValidation is passed, and ParsePresentation or a constructor with
// WithVCValidation. VCDM 2.0 sets no limit, so n <= 0 leaves the count
// unbounded, which is the default. Each enclosed credential whose JwtProof2020
// proof names no kid may cost up to 16 signature checks of its own, so set n
// when verifying presentations from presenters you do not trust.
func WithMaxCredentials(n int) PresentationOpt {
	return func(p *presentationOptions) {
		p.maxCredentials = n
	}
}

// WithVCValidation verifies every credential embedded in the presentation.
// With no arguments only each credential's proof is verified; pass vc options
// to add checks, which are forwarded to vc.Credential.Verify as given, e.g.
//
//	vp.WithVCValidation(vc.WithSchemaValidation(), vc.WithCheckRevocation())
//
// The presentation's resolver is passed along, so callers do not repeat
// vc.WithResolver unless they want a different one for the credentials.
//
// Presentation.Verify verifies the embedded credentials by default, so there
// WithVCValidation() with no arguments changes nothing and serves to forward vc
// options. ParsePresentation, the New*Presentation constructors and AddProof
// verify no embedded credential unless this option is passed.
func WithVCValidation(opts ...vc.CredentialOpt) PresentationOpt {
	return func(p *presentationOptions) {
		p.isValidateVC = true
		p.vcOpts = append(p.vcOpts, opts...)
	}
}

// WithSkipVCValidation opts out of the embedded-credential verification that
// Presentation.Verify does by default. Use it when the caller verifies each
// credential separately with its own options. ParsePresentation and the
// constructors verify credentials only on request; passed there with
// WithVCValidation, the later of the two options wins.
func WithSkipVCValidation() PresentationOpt {
	return func(p *presentationOptions) {
		p.isValidateVC = false
	}
}

// WithBaseURL sets the DID base URL for presentation processing.
func WithBaseURL(baseURL string) PresentationOpt {
	return func(p *presentationOptions) {
		p.didBaseURL = baseURL
	}
}

// WithVerificationMethodKey sets the verification method fragment used when
// signing — e.g. "key-2". When omitted, the SDK resolves the holder DID and
// picks its only VM, or the latest VM in the authentication relationship
// array that may sign now: no revoked time, a future one included, not
// expired, and no hard reason (keyCompromise).
//
// The cryptosuite is chosen from the bound VM's key type. If the DID holds
// keys of DIFFERENT types, you MUST pin the VM here, otherwise the selected
// VM may not match your signer.
//
// For JSON presentations pass it to AddProofByProvider / AddProof; the
// constructors and Parse functions ignore it (see the TODO on
// PresentationOpt). For JWT presentations pass it to NewJWTPresentation, which
// builds the header from it; the JWT signing calls refuse it, since the kid is
// already fixed. AddCustomProof (JSON or JWT) refuses it too: the proof
// arrives signed.
func WithVerificationMethodKey(key string) PresentationOpt {
	return func(p *presentationOptions) {
		if key == "" {
			return
		}
		p.verificationMethodKey = key
	}
}

// WithVerifyProof enables proof verification during presentation parsing.
// Signing calls ignore it; to check a proof added with AddCustomProof, call
// Verify afterwards.
func WithVerifyProof() PresentationOpt {
	return func(p *presentationOptions) {
		p.isVerifyProof = true
	}
}

// WithCheckExpiration refuses a presentation outside the validity period it
// states, at the current time widened by WithLeeway: validFrom/validUntil and
// issuanceDate/expirationDate, each when present (VCDM 1.1 §4.10 defines no
// date for a presentation; did-jwt-vc writes the second pair). A date member
// that is there but is not a date-time string is an error; one without a time
// zone is read as UTC. For a JWT presentation, and for the JWT of a
// JwtProof2020 proof, it also enforces nbf and exp (RFC 7519 §4.1.4, §4.1.5).
func WithCheckExpiration() PresentationOpt {
	return func(p *presentationOptions) {
		p.isCheckExpiration = true
	}
}

// WithLeeway tolerates clock skew between holder and verifier: every time check
// against the current time — validFrom/validUntil, issuanceDate/expirationDate
// and the nbf/exp of the JWT or of a JwtProof2020 proof's JWT —
// is widened by d on both sides. It turns no check on by itself. Zero, the
// default, compares exactly; a negative d counts as zero. With
// WithVCValidation the same leeway reaches the embedded credentials, unless a
// vc.WithLeeway passed there says otherwise. A large d also keeps an expired
// presentation usable for that long, so keep it to the skew you expect.
func WithLeeway(d time.Duration) PresentationOpt {
	return func(p *presentationOptions) {
		p.leeway = max(d, 0)
	}
}

// WithChallenge (signing) binds the presentation proof to the nonce the
// verifier issued, so the presentation cannot be replayed. It is signed as part
// of the proof configuration (Data Integrity § 3.2.5). JWT: nonce claim, set by
// NewJWTPresentation or AddProofByProvider. AddCustomProof (JWT or JSON) refuses
// it: the proof arrives signed — for JSON set proof.Challenge before signing.
// NewJSONPresentation refuses it too, since the JSON-LD proof is written when
// signing, and so do Parse and Verify: to check the nonce pass
// WithExpectedChallenge.
func WithChallenge(challenge string) PresentationOpt {
	return func(p *presentationOptions) {
		p.challenge = challenge
	}
}

// WithDomain (signing) binds the presentation proof to the relying party it is
// intended for. Signed alongside challenge; JWT: aud claim, same placement rule,
// and refused where WithChallenge is. To check it pass WithExpectedDomain.
func WithDomain(domain string) PresentationOpt {
	return func(p *presentationOptions) {
		p.domain = domain
	}
}

// WithReplaceProof (signing) lets a signing call replace a signature the
// presentation already carries. Without it, signing something already signed
// is refused.
//
// A JWT holds one signature, so there is no way to add a second: the first is
// gone either way. The option exists so that losing it is a choice — the usual
// reason to want it is a verifier handing out a fresh challenge, where
// re-signing is exactly the intent. The new signature differs from the old one
// even over identical claims (ECDSA draws a fresh nonce), so the token's bytes
// change with it.
//
// JSON-LD presentations append proofs rather than replacing them, so their
// signing calls refuse the option instead of ignoring it.
func WithReplaceProof() PresentationOpt {
	return func(p *presentationOptions) {
		p.replaceProof = true
	}
}

// refuseOverwrite stops a JWT signing call from replacing a signature the
// presentation already carries, unless the caller passed WithReplaceProof.
// Shared by the vp+jwt and VC 1.1 JWT presentations, which both hold exactly
// one signature.
func refuseOverwrite(current string, options *presentationOptions) error {
	if current == "" || options.replaceProof {
		return nil
	}
	return fmt.Errorf(
		"presentation is already signed; signing again would replace that signature — pass WithReplaceProof to do so deliberately")
}

// WithExpectedChallenge (verifying) requires every verified proof to carry this
// challenge; a missing or different value fails verification. Implies
// WithVerifyProof, since the challenge is only trustworthy on a verified proof.
// Signing calls ignore it, as every verify-only option; use WithChallenge there.
func WithExpectedChallenge(challenge string) PresentationOpt {
	return func(p *presentationOptions) {
		p.expectedChallenge = challenge
		p.isVerifyProof = true
	}
}

// WithExpectedDomain (verifying) requires every verified proof to carry this
// domain; a missing or different value fails verification. Implies
// WithVerifyProof, since the domain is only trustworthy on a verified proof.
// Signing calls ignore it, as every verify-only option; use WithDomain there.
func WithExpectedDomain(domain string) PresentationOpt {
	return func(p *presentationOptions) {
		p.expectedDomain = domain
		p.isVerifyProof = true
	}
}

// WithRequireAudience (verifying) requires the presentation to be bound to this
// verifier, and must be paired with WithExpectedDomain to say who that is.
// Passing it alone is a configuration error: verification fails with
// "WithRequireAudience needs WithExpectedDomain" on both the JWT and the JSON-LD
// path, rather than appearing to enforce something.
//
// Why it cannot stand alone: checking only that an audience exists checks
// nothing worth having. A presentation minted for a different verifier carries
// an audience too, so it would pass. Binding needs both halves — the claim in
// the presentation, and the identity of whoever is reading it.
//
// RFC 7519 §4.1.3 puts the aud rule on "the principal processing the claim":
// the verifying application, which alone knows who it is. The SDK checks aud
// against the identity WithExpectedDomain gives it, and then requires aud to
// be present; a verifier that passes no identity keeps that duty itself.
// WithRequireAudience makes forgetting WithExpectedDomain an error, so a
// verifier cannot believe aud was checked when it was not.
//
// Without WithExpectedDomain, a presentation minted for one verifier still
// verifies at another, which is the replay the aud claim exists to prevent.
//
// The two data models carry the binding in different places: a JWT or vp+jwt
// presentation in the aud claim, a JSON-LD one in proof.domain. WithExpectedDomain
// is checked against whichever applies, so pairing the two options works on
// either path.
func WithRequireAudience() PresentationOpt {
	return func(p *presentationOptions) {
		p.requireAudience = true
		p.isVerifyProof = true
	}
}

// WithResolver sets the document resolver for presentation signing/verification.
func WithResolver(resolver verificationmethod.ResolverProvider) PresentationOpt {
	return func(p *presentationOptions) {
		p.resolver = resolver
	}
}

// WithJSONLDLimits bounds the JSON-LD work verifying the presentation can
// cause, as vc.WithJSONLDLimits does for a credential, and is passed on to each
// embedded credential when WithVCValidation is set. A document over a limit is
// refused with processor.ErrTooManyValues or
// processor.ErrTooManyScopedContextUses.
//
// No limit is set by default; signing calls ignore it. Limits passed in
// WithVCValidation's own options are applied after these and win.
func WithJSONLDLimits(limits processor.JSONLDLimits) PresentationOpt {
	return func(p *presentationOptions) {
		p.jsonldLimits = limits
	}
}

// WithSDSelectivePaths (issuing, vp+sd-jwt) makes the named fields selectively
// disclosable in a vp+sd-jwt presentation. A path to, or into, a claim a
// verifier decides on is refused: @context, type, credentialStatus,
// credentialSchema, relatedResource, iss, aud, exp, nbf, cnf, holder,
// verifiableCredential, nonce, iat, validFrom and validUntil. Only
// NewJOSEPresentation takes it; other calls refuse it with
// ErrOptionNotApplicable.
func WithSDSelectivePaths(paths []string) PresentationOpt {
	return func(p *presentationOptions) {
		p.sdSelectivePaths = paths
	}
}

// WithSDHashAlgorithm (issuing, vp+sd-jwt) selects the hash algorithm for
// SD-JWT digests: sha-256 (the default, RFC 9901 §4.1.1), sha-384 or sha-512.
// It needs WithSDSelectivePaths; on its own, or passed to any call but
// NewJOSEPresentation, it is refused with ErrOptionNotApplicable.
func WithSDHashAlgorithm(alg string) PresentationOpt {
	return func(p *presentationOptions) {
		p.sdAlg = alg
	}
}

// ErrKeyBinding is wrapped by the error Verify returns when the presentation's
// key binding is refused: WithKBJWT was given and the KB-JWT is missing or
// does not verify (RFC 9901 §7.3 steps 2 and 5).
var ErrKeyBinding = kbjwt.ErrKeyBinding

// WithKBJWT (verifying) requires a Key Binding JWT (RFC 9901 §7.3) on a
// vp+sd-jwt presentation. The audience is this verifier's identifier, the nonce
// was given to the holder for this transaction. Pass it to Verify, or to
// ParseJOSEPresentation with the token. Whether Key Binding is required is the
// verifier's choice, never the token's (§7.3 step 1): without WithKBJWT a
// KB-JWT the token carries is not checked and is no reason to refuse it.
// With it, a missing KB-JWT or one that does not verify is refused with an
// error wrapping ErrKeyBinding.
//
// Implies WithVerifyProof. A constructor, a signing call, a JSON-LD or a
// VCDM 1.1 JWT presentation refuses it with ErrOptionNotApplicable. A vp+jwt
// carries no KB-JWT, so verifying one with it fails with ErrKeyBinding.
func WithKBJWT(audience, nonce string) PresentationOpt {
	return func(p *presentationOptions) {
		p.kb.Required = true
		p.kb.Audience = audience
		p.kb.Nonce = nonce
		p.isVerifyProof = true
	}
}

// WithKBJWTMaxAge sets the maximum age of the iat claim in the KB-JWT. The
// default is 5 minutes; a negative age is refused. It goes with WithKBJWT:
// a non-zero age without it is refused with ErrOptionNotApplicable, and zero
// means the default.
func WithKBJWTMaxAge(d time.Duration) PresentationOpt {
	return func(p *presentationOptions) {
		p.kb.MaxAge = d
	}
}

// WithKBJWTClockSkew sets the clock skew tolerance for KB-JWT time checks (iat,
// exp, nbf). The default is zero; a negative skew is refused. It goes with
// WithKBJWT: a non-zero skew without it is refused with
// ErrOptionNotApplicable.
func WithKBJWTClockSkew(d time.Duration) PresentationOpt {
	return func(p *presentationOptions) {
		p.kb.ClockSkew = d
	}
}

// signingOptions returns opts for a signing call, minus proof verification:
// there is no signature to verify before signing, and the signing paths check
// the fresh signature against the verification method's key. The other
// options (expiration, embedded VC validation) check the content, so they run
// before the signer is called. Verify-only options (WithExpected*) imply
// verification, so clearing the flag leaves them without effect here. The three-index slice makes append allocate,
// so the caller's slice is never written to.
func signingOptions(opts []PresentationOpt) []PresentationOpt {
	return append(opts[:len(opts):len(opts)], func(p *presentationOptions) { p.isVerifyProof = false })
}

// verifyOptions prepends WithVCValidation() so that inner credentials are
// verified by default. The caller's options run after the default, so
// WithSkipVCValidation() overrides it. WithVerifyProof is added by each
// Verify method itself.
func verifyOptions(opts []PresentationOpt) []PresentationOpt {
	return append([]PresentationOpt{WithVCValidation()}, opts...)
}

func getOptions(opts ...PresentationOpt) *presentationOptions {
	options := &presentationOptions{
		isValidateVC:          false,
		isVerifyProof:         false,
		isCheckExpiration:     false,
		didBaseURL:            config.BaseURL,
		verificationMethodKey: "",
		resolver:              nil,
	}

	for _, opt := range opts {
		opt(options)
	}

	if options.resolver == nil {
		options.resolver = verificationmethod.NewHTTPResolver(options.didBaseURL)
	}

	return options
}

// ParsePresentation parses a presentation into a Presentation.
func ParsePresentation(rawPresentation []byte, opts ...PresentationOpt) (Presentation, error) {
	p, err := parsePresentation(rawPresentation, opts...)
	if err != nil {
		// The parsers return concrete pointer types; a nil one must not reach
		// the caller as a non-nil Presentation.
		return nil, err
	}
	return p, nil
}

func parsePresentation(rawPresentation []byte, opts ...PresentationOpt) (Presentation, error) {
	if len(rawPresentation) == 0 {
		return nil, fmt.Errorf("presentation is empty")
	}

	// COSE_Sign1 input is routed by its tag-18 head; the COSE parser judges the rest.
	if cose.IsCOSESign1(rawPresentation) {
		return ParseCOSEPresentation(rawPresentation, opts...)
	}

	if isJSONPresentation(rawPresentation) {
		return ParseJSONPresentation(rawPresentation, opts...)
	}

	valStr := strings.TrimSpace(strings.Trim(string(rawPresentation), "\""))
	if isJWTPresentation(valStr) {
		parts := strings.Split(valStr, ".")
		if len(parts) >= 2 {
			// The header decides the parser, so it is read by the rules every
			// parser reads it with.
			header, err := jwtutil.DecodeHeaderSegment(parts[0])
			if err != nil {
				return nil, fmt.Errorf("failed to parse presentation: invalid JWT header: %w", err)
			}
			if typ, ok := header["typ"].(string); ok && isJOSEPresentationTyp(typ) {
				return ParseJOSEPresentation(valStr, opts...)
			}
		}
		return ParseJWTPresentation(valStr, opts...)
	}

	if isSDJWTShaped(valStr) {
		p, err := ParseJOSEPresentation(valStr, opts...)
		if err != nil {
			return nil, err
		}
		return p, nil
	}

	return nil, fmt.Errorf("failed to parse presentation: not a valid JSON, JWT, or COSE presentation")
}

// ParsePresentationWithValidation parses a presentation into a Presentation with validation.
func ParsePresentationWithValidation(rawPresentation []byte) (Presentation, error) {
	return ParsePresentation(rawPresentation, WithVCValidation(), WithVerifyProof())
}

func isJSONPresentation(rawPresentation []byte) bool {
	if len(rawPresentation) == 0 {
		return false
	}

	if !json.Valid(rawPresentation) {
		return false
	}

	var jsonMap map[string]interface{}
	err := json.Unmarshal(rawPresentation, &jsonMap)
	if err != nil {
		return false
	}

	return true
}

// isJWTPresentation reports whether the value has the three-segment shape of a
// compact JWS.
//
// Disclosures are deliberately not tolerated here. Nothing in this package
// reconstructs them — both presentation parsers split the raw string on "." and
// take the third segment as the signature, so a token ending in "~..." yields a
// signature with the disclosures glued on. Accepting the shape only moved the
// failure from parsing, where it names the problem, to verification, where it
// surfaces as "illegal base64 data".
func isJWTPresentation(valStr string) bool {
	valStr = strings.Trim(valStr, "\"")
	regex := `^[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+$`
	match, _ := regexp.MatchString(regex, valStr)
	return match
}

// isSDJWTShaped reports whether the value looks like a compact JWS carrying
// SD-JWT disclosures, so the caller can say so instead of reporting a generic
// parse failure on something that is merely unsupported.
func isSDJWTShaped(valStr string) bool {
	valStr = strings.Trim(valStr, "\"")
	head, _, found := strings.Cut(valStr, "~")
	return found && isJWTPresentation(head)
}
