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

	// Serialize returns the presentation in its native format:
	// the JWT string (JWT) or the JSON object with proof (JSON).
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

// ErrCredentialNotObject is returned when a JSON presentation is built or
// signed with a credential that is not a JSON object, such as a JWT. VCDM 2.0
// §4.13 allows only objects there, and a Data Integrity proof cannot cover
// anything else.
var ErrCredentialNotObject = errors.New("a JSON presentation holds JSON credentials only")

// PresentationOpt configures presentation processing options.
//
// TODO(opts): one option type is reused across constructors, Parse, signing
// and verification, so some options are meaningless in some call sites and
// are silently ignored there (e.g. WithVerificationMethodKey on
// NewJSONPresentation, which only signing reads). Splitting into
// per-operation option sets is planned; until then each option documents
// where it applies. On the signing calls a verify-only option (WithVerifyProof,
// WithExpected*) is ignored. JWT signing refuses the kid, which NewJWTPresentation
// fixes; AddCustomProof refuses what the signed proof already carries (kid, and
// challenge/domain). JSON-LD AddProofByProvider applies kid, challenge, domain.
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
	// requireAudience turns the aud claim from "checked only when the caller
	// names itself" into "must be checked", per RFC 7519 §4.1.3.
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
	// KB-JWT verification (RFC 9901 §7.3): when requireKB is true, a
	// Key Binding JWT is required and verified; audience and nonce must be
	// non-empty.
	requireKB   bool
	kbAudience  string
	kbNonce     string
	kbMaxAge    time.Duration
	kbClockSkew time.Duration
}

// WithExpectedProofPurpose tells Verify to expect this proof purpose instead of
// authentication. Data Integrity 1.0 §4.4 requires the comparison. An empty
// purpose leaves the default in place.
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
// n <= 0 leaves the proof set unbounded, which is the default.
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
// unbounded, which is the default.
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
// picks its only VM, or the latest active VM in the authentication
// relationship array.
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
func WithChallenge(challenge string) PresentationOpt {
	return func(p *presentationOptions) {
		p.challenge = challenge
	}
}

// WithDomain (signing) binds the presentation proof to the relying party it is
// intended for. Signed alongside challenge; JWT: aud claim, same placement rule.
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

// refuseReplaceOnJSONLD stops WithReplaceProof from reaching a JSON-LD signing
// call. Those calls append to the proof set, so honouring the option would mean
// silently appending when the caller asked to replace. Refused rather than
// ignored: with several proofs in a set, "replace" has no settled meaning yet,
// and refusing now leaves room to define one later without breaking anyone.
func refuseReplaceOnJSONLD(options *presentationOptions) error {
	if !options.replaceProof {
		return nil
	}
	return fmt.Errorf(
		"WithReplaceProof does not apply to JSON-LD: proofs are appended to the proof set, not replaced; build a new presentation without the proof to re-sign")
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
// RFC 7519 §4.1.3 states the rule this enforces — "If the principal processing
// the claim does not identify itself with a value in the aud claim when this
// claim is present, then the JWT MUST be rejected" — but enforcing it by default
// would break every verifier that does not name itself today, so it is opt-in.
//
// Without it, a presentation minted for one verifier still verifies at another,
// which is the replay the aud claim exists to prevent.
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
// disclosable in a vp+sd-jwt presentation. A path into a claim a verifier
// decides on (vpSecuredClaims) is refused.
func WithSDSelectivePaths(paths []string) PresentationOpt {
	return func(p *presentationOptions) {
		p.sdSelectivePaths = paths
	}
}

// WithSDHashAlgorithm (issuing, vp+sd-jwt) selects the hash algorithm for
// SD-JWT digests: sha-256 (the default, RFC 9901 §4.1.1), sha-384 or sha-512.
// It needs WithSDSelectivePaths; on its own it is refused.
func WithSDHashAlgorithm(alg string) PresentationOpt {
	return func(p *presentationOptions) {
		p.sdAlg = alg
	}
}

// WithKBJWT (verifying) requires a Key Binding JWT (RFC 9901 §7.3) on a
// vp+sd-jwt presentation. The audience is this verifier's identifier, the nonce
// was given to the holder for this transaction. Pass it to Verify, or to
// ParseJOSEPresentation with the token. A token that carries a KB-JWT parses
// without it, but verifying without it refuses the KB-JWT. That refusal is
// the SDK's policy, not a rule of RFC 9901 §7.3, which lets a verifier that
// does not require Key Binding accept an SD-JWT+KB: the SDK takes a verifier
// without WithKBJWT to expect an SD-JWT, whose final component RFC 9901 §4
// requires to be empty, so a KB-JWT is never accepted unchecked. Whether Key
// Binding is required is the verifier's choice, never the token's (§7.3 step 1).
//
// Implies WithVerifyProof.
func WithKBJWT(audience, nonce string) PresentationOpt {
	return func(p *presentationOptions) {
		p.requireKB = true
		p.kbAudience = audience
		p.kbNonce = nonce
		p.isVerifyProof = true
	}
}

// WithKBJWTMaxAge sets the maximum age of the iat claim in the KB-JWT. The
// default is 5 minutes; a negative age is refused.
func WithKBJWTMaxAge(d time.Duration) PresentationOpt {
	return func(p *presentationOptions) {
		p.kbMaxAge = d
	}
}

// WithKBJWTClockSkew sets the clock skew tolerance for KB-JWT time checks (iat,
// exp, nbf). The default is zero; a negative skew is refused.
func WithKBJWTClockSkew(d time.Duration) PresentationOpt {
	return func(p *presentationOptions) {
		p.kbClockSkew = d
	}
}

// hasSDOptions reports whether any vp+sd-jwt issuing option was set. Kept
// beside the fields so a new SD option is added here too.
func (o *presentationOptions) hasSDOptions() bool {
	return len(o.sdSelectivePaths) > 0 || o.sdAlg != ""
}

// kbParams is the KB-JWT policy WithKBJWT and its companions set.
func (o *presentationOptions) kbParams() kbjwt.Params {
	return kbjwt.Params{Audience: o.kbAudience, Nonce: o.kbNonce, MaxAge: o.kbMaxAge, ClockSkew: o.kbClockSkew}
}

// refuseSDJWTOnlyOptions stops a vp+sd-jwt option from reaching a format that
// cannot honour it. Ignoring WithSDSelectivePaths would sign in clear a value
// the holder meant to withhold, and ignoring WithKBJWT would accept a
// presentation with no key binding from a verifier that asked for one (RFC
// 9901 §7.3 step 2).
func refuseSDJWTOnlyOptions(o *presentationOptions, format string) error {
	if o.hasSDOptions() {
		return fmt.Errorf("WithSDSelectivePaths and WithSDHashAlgorithm apply to vp+sd-jwt only; issue the presentation with NewJOSEPresentation")
	}
	if o.requireKB {
		return fmt.Errorf("WithKBJWT applies to vp+sd-jwt only; this presentation is %s, which carries no key binding JWT", format)
	}
	return nil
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

	return nil, fmt.Errorf("failed to parse presentation")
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
