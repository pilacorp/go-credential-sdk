package vp

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didsource"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/kbjwt"
	"github.com/pilacorp/go-credential-sdk/credential/internal/keyrule"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// Config holds package configuration.
var config = struct {
	BaseURL string
}{
	BaseURL: "https://api.ndadid.vn/api/v1/did",
}

// Init sets the URL DIDs are read from when a call passes neither WithBaseURL
// nor a resolver. An empty baseURL changes nothing.
func Init(baseURL string) {
	if baseURL != "" {
		config.BaseURL = baseURL
	}
}

type Presentation interface {
	// Verify checks the presentation. A nil error does not say that it names its
	// holder: check that holder is not empty before you read it. On a JSON
	// presentation whose proof is not a JwtProof2020, only WithRequireHolderMatch
	// shows that this holder signed.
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

// ErrAudienceUnbound is returned by Verify when the presentation's binding to
// its verifier must be checked and WithExpectedDomain does not say who the
// verifier is: when WithRequireAudience is set, on any presentation, when
// WithExpectedDomain is given an empty domain (that refusal also wraps
// jose.ErrInvalidArgument), and when a presentation secured as a JWT or CWT
// (vp+jwt, vp+sd-jwt, VC 1.1 JWT, vp+cose, a JwtProof2020 proof) carries an
// aud, which must name the verifier (RFC 7519 §4.1.3); that refusal also wraps
// jwt.ErrAudience.
//
// Checking only that some audience exists checks nothing worth having,
// because a presentation minted for a different verifier carries one too.
var ErrAudienceUnbound = errors.New("the presentation's audience cannot be checked: pass WithExpectedDomain with this verifier's identity")

// ErrChallengeMismatch is returned by Verify when WithExpectedChallenge is
// set and the presentation's signed challenge differs: the nonce claim on the
// JWT paths, a JwtProof2020 proof included, the payload's nonce on vp+cose,
// proof.challenge on JSON-LD. Use errors.Is to test.
var ErrChallengeMismatch = errors.New("presentation challenge does not match the expected challenge")

// ErrChallengeUnsigned is returned by Verify when WithExpectedChallenge or
// WithExpectedDomain is set and a proof that is checked does not sign
// proof.challenge and proof.domain, so whoever holds the presentation can write
// the expected value there. WithAcceptUnsignedChallenge accepts such a proof.
// It is jsonmap.ErrChallengeUnsigned. Use errors.Is to test.
var ErrChallengeUnsigned = jsonmap.ErrChallengeUnsigned

// ErrDomainMismatch is returned by Verify when WithExpectedDomain is set and
// the presentation is not bound to it: aud on the JWT paths, a JwtProof2020
// proof included, and on vp+cose; proof.domain on JSON-LD. Use errors.Is to test.
var ErrDomainMismatch = errors.New("presentation domain does not match the expected domain")

// ErrCredentialNotCarried is returned when a JSON presentation is given a
// credential it cannot carry:
//   - an entry that is not a JSON object, such as a token string, at build,
//     signing and verification: VCDM 2.0 §4.13 allows only objects in
//     verifiableCredential, and a Data Integrity proof cannot cover anything
//     else. Verifying a presentation secured only by JwtProof2020 refuses it
//     under the 2.0 context alone, with ErrNonConformingDocument beside this
//     error, and not with WithLegacyDocuments;
//   - a VC 1.1 JWT (*vc.JWTCredential) at build, however it was obtained:
//     present it with NewJWTPresentation under the VC 1.1 context, or issue it as vc+jwt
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
// A nil option is refused with jose.ErrInvalidArgument by every call.
//
// TODO(opts): split into per-operation option sets.
type PresentationOpt func(*presentationOptions)

// presentationOptions holds configuration for presentation processing.
type presentationOptions struct {
	isValidateVC bool
	// vcOpts is forwarded to every embedded credential's Verify when
	// isValidateVC is set; the presentation resolver is prepended.
	vcOpts        []vc.CredentialOpt
	isVerifyProof bool
	// legacyDocuments is WithLegacyDocuments.
	legacyDocuments bool
	// knownContexts are the @context values WithKnownContexts approves.
	knownContexts           []interface{}
	isCheckExpiration       bool
	leeway                  time.Duration
	didSource               didsource.Source // decides resolver, below
	verificationMethodKey   string
	resolver                verificationmethod.ResolverProvider
	proofVerificationMethod string
	// keyRule is what WithAcceptKey and WithAcceptRevokedKeys say.
	keyRule keyrule.Rule
	// expectedProofPurpose overrides the authentication a VP verifier expects.
	expectedProofPurpose string
	// Signing: written into proof.challenge / proof.domain.
	challenge string
	domain    string
	// Verifying: every checked proof must carry exactly these values.
	expectedChallenge string
	expectsChallenge  bool // WithExpectedChallenge was passed, whatever its value
	expectedDomain    string
	expectsDomain     bool // WithExpectedDomain was passed, whatever its value
	// requireAudience makes verifying any presentation without
	// WithExpectedDomain an error rather than a pass with aud and domain unchecked.
	requireAudience bool
	// requireHolderMatch refuses a JSON presentation none of whose proofs is by
	// its holder, and a token that names neither holder nor iss.
	requireHolderMatch bool
	// acceptsUnsignedChallenge is WithAcceptUnsignedChallenge.
	acceptsUnsignedChallenge bool
	// Signing: allow a signing call to replace a signature already present.
	replaceProof bool
	// maxProofs caps the proofs a JSON-LD presentation may carry; 0 means no cap.
	maxProofs int
	// maxCredentials caps the credentials a presentation may hold when they
	// are verified; 0 means no cap.
	maxCredentials int
	// jsonldLimits bounds the JSON-LD work Verify lets a document cause.
	jsonldLimits processor.JSONLDLimits
	// contextLoader returns the contexts the SDK does not bundle.
	contextLoader processor.ContextLoaderFunc
	// SD-JWT options (vp+sd-jwt): paths that become selectively disclosable.
	sdSelectivePaths []string
	sdAlg            string
	// kb is the KB-JWT policy WithKBJWT and its companions set (RFC 9901 §7.3).
	kb kbjwt.Policy
}

// WithExpectedProofPurpose tells Verify to expect this proof purpose instead of
// authentication. Data Integrity 1.0 §4.4 requires the comparison. A
// JwtProof2020 proof has no proofPurpose: its JWT must carry the vp claim,
// which only authentication accepts. A presentation secured as a JWT or
// COSE_Sign1 has none either, and its key is always one listed under
// authentication: another purpose is refused there, wrapping
// ErrOptionNotApplicable and jsonmap.ErrProofPurposeMismatch. An empty purpose
// leaves the default in place. A Parse function needs WithVerifyProof beside it
// and returns ErrOptionNotApplicable otherwise.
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
// must verify; with this option only the selected proof is checked. A
// presentation secured as a JWT or COSE_Sign1 has one signature and no proof to
// select, so Verify refuses the option there with ErrOptionNotApplicable; to
// accept one key only, pass WithResolver a resolver whose documents list that
// key alone. An empty vm selects no proof, as if the option were left out. It
// does not turn the proof check on: a Parse function needs WithVerifyProof
// beside it and returns ErrOptionNotApplicable otherwise. With
// WithCheckExpiration in place of WithVerifyProof it is accepted, and says whose
// exp and nbf count when the presentation carries JwtProof2020 proofs: that
// checks dates only, no signature. AddCustomProof does not read it.
func WithProofVerificationMethod(vm string) PresentationOpt {
	return func(p *presentationOptions) {
		p.proofVerificationMethod = vm
	}
}

// WithMaxProofs makes Verify refuse a JSON-LD presentation that carries more
// than n proofs, before its embedded credentials are verified and before any
// DID is resolved, and holds each embedded credential to the same n; a
// vc.WithMaxProofs passed through WithVCValidation sets another cap for them,
// or none with 0. A JWT presentation holds one signature, so there the option
// only bounds the credentials.
// JwtProof2020 proofs whose JWT names no kid try at most 16 keys in all across
// the presentation's proof set, whatever this cap. n <= 0 leaves the proof set
// unbounded, which is the default.
func WithMaxProofs(n int) PresentationOpt {
	return func(p *presentationOptions) {
		p.maxProofs = n
	}
}

// WithAcceptKey makes accept decide, at Verify, over both the revoked and the
// expires of each key that signed, as vc.WithAcceptKey does for a credential;
// its godoc has an example that still refuses an expired key, and says what
// accepting a revoked one gives up. It holds for the presentation, for every
// credential verified in it and for their status lists. To give the credentials
// another rule, or to set one for them alone, pass the vc option through
// WithVCValidation; vc.WithAcceptKey(didresolver.DefaultAcceptKey) there keeps the
// default for them, while nil leaves this rule in force. Of this option and
// WithAcceptRevokedKeys the later one is used; nil changes nothing.
func WithAcceptKey(accept didresolver.AcceptKeyFunc) PresentationOpt {
	return func(p *presentationOptions) { p.keyRule.UseAcceptKey(accept) }
}

// WithAcceptRevokedKeys is the short form of WithAcceptKey that lets
// Verify accept keys revoked for one of reasons, until the key expires, as
// vc.WithAcceptRevokedKeys does for a credential, whose godoc says what
// that gives up. It reaches what WithAcceptKey reaches; a vc option for keys
// passed through WithVCValidation replaces it for the credentials. Repeated calls
// add reasons.
func WithAcceptRevokedKeys(reasons ...string) PresentationOpt {
	reasons = slices.Clone(reasons)
	return func(p *presentationOptions) { p.keyRule.AddReasons(reasons...) }
}

// ErrTooManyCredentials is returned when a presentation holds more credentials
// than WithMaxCredentials allows. Use errors.Is to test.
var ErrTooManyCredentials = errors.New("too many credentials in the presentation")

// errNilPresentation is what every method that returns an error answers on a
// nil presentation, such as one kept after the error of New or Parse was
// ignored.
var errNilPresentation = fmt.Errorf("%w: presentation is nil", jose.ErrInvalidArgument)

// WithMaxCredentials refuses a presentation that holds more than n
// credentials with ErrTooManyCredentials, before its own proof is checked,
// any DID is resolved or any credential is parsed as a credential. It applies
// only where the enclosed credentials are verified: Verify unless
// WithSkipVCValidation is passed, and ParsePresentation or a constructor with
// WithVCValidation. VCDM 2.0 sets no limit, so n <= 0 leaves the count
// unbounded, which is the default. Each enclosed credential whose JwtProof2020
// proof names no kid may cost up to 16 signature checks of its own, and a small
// vc+jwt, vc+sd-jwt or vc+cose about 3 ms and 2 MB of allocation, so set n when verifying
// presentations from presenters you do not trust.
func WithMaxCredentials(n int) PresentationOpt {
	return func(p *presentationOptions) {
		p.maxCredentials = n
	}
}

// WithVCValidation verifies every credential embedded in the presentation.
// With no arguments each credential's proof is verified, and its validity
// period under WithCheckExpiration; pass vc options to add checks, which are
// forwarded to vc.Credential.Verify as given, e.g.
//
//	vp.WithVCValidation(vc.WithSchemaValidation(), vc.WithCheckRevocation())
//
// These options of the presentation hold for the credentials too, so callers
// repeat one only to give the credentials another value: WithResolver,
// WithBaseURL, WithLeeway, WithCheckExpiration, WithJSONLDLimits,
// WithMaxProofs, WithContextLoader, WithLegacyDocuments,
// WithAcceptKey, WithAcceptRevokedKeys and, as their
// vc.WithExpectedAudience, WithExpectedDomain. With neither WithResolver nor
// WithBaseURL that is the URL given to vp.Init: vc.Init does not reach a
// credential inside a presentation. For the status lists those credentials name
// they hold as well, but for WithLeeway, WithCheckExpiration and
// WithLegacyDocuments: the dates of a list are always checked, with a skew of one
// minute.
//
// vc.WithKBJWT passed here is required of every credential, and refuses one of
// a format that carries no KB-JWT. To require it of some of them only, pass
// WithSkipVCValidation and call Verify on each credential with its own options;
// none of the presentation's reaches it then.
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

// WithBaseURL sets the URL DIDs are read from over HTTP: the holder's, those of
// other parties whose keys its document lists, the one whose key a JSON presentation or
// a token without a holder names, and those the embedded credentials need. Of this option and WithResolver the later one
// is used. An empty baseURL is read as vc.WithBaseURL reads it.
func WithBaseURL(baseURL string) PresentationOpt {
	return func(p *presentationOptions) {
		p.didSource.UseURL(baseURL)
	}
}

// WithVerificationMethodKey pins the signing method by ID or fragment.
// Use "#key-2" to force a fragment. A pin containing "://" can name another
// method. For a bare URN, token builders prefer an existing fragment
// (see verificationmethod.NormalizeVerificationMethodURL).
//
// Without a pin the SDK selects a method listed for authentication in the
// holder's document using verificationmethod.SelectDefaultSigningVM or,
// for VC-JOSE-COSE formats, verificationmethod.SelectDefaultJOSESigningVM.
//
// The cryptosuite is chosen from the bound VM's key type. If the DID holds keys
// on two curves (secp256k1 and P-256), pin the VM here: otherwise the selected
// VM may not be your signer's, and signing fails.
//
// A presentation without a holder needs the full URL of the key with its fragment,
// such as "did:example:123#key-2": nothing else says whose key it is.
//
// On a JSON presentation a full DID URL may name a key of another DID, to add that
// party's proof. Under WithRequireHolderMatch, Verify refuses the presentation with
// ErrSignerNotHolder unless the holder signs it too. A JWT, SD-JWT or COSE
// presentation is signed by its holder alone: Verify refuses one signed with
// the key of a DID other than the holder it names, unless the holder's own document
// lists that key for authentication. That key, a key of a holder that is not a DID,
// and one whose id has no "#" must be a JsonWebKey with only publicKeyJwk
// (VC-JOSE-COSE §4.2). A type mismatch wraps verificationmethod.ErrMethodNotFound.
// If the key is also revoked, signing reports verificationmethod.ErrKeyRevoked
// first, while Verify checks type first. A VP 1.1 JWT takes any type.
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
// AddProof and AddProofByProvider ignore it. AddCustomProof on a JSON-LD
// presentation checks the proof it is given; for one attached to a token, call
// Verify afterwards.
func WithVerifyProof() PresentationOpt {
	return func(p *presentationOptions) {
		p.isVerifyProof = true
	}
}

// WithKnownContexts approves @context values beyond the contexts the SDK
// bundles, for Verify of a presentation whose proof is over its RDF, as
// vc.WithKnownContexts does for a credential (VC Data Integrity 1.0 §4.6).
// Before the presentation's proof is checked, every @context in it is held to
// this list, the carried credentials, their proofs and envelopes included,
// since that proof covers them. Below the presentation's root member
// verifiableCredential the values of vc.WithKnownContexts passed through
// WithVCValidation approve too, while the carried credentials are verified
// (not under WithSkipVCValidation). Each carried credential's own check needs
// the vc list, so for a credential's @context pass it there. Pass the
// @context as signed, after the proof suite added its own context. It supplies
// no content: a URL the SDK does not bundle still needs WithContextLoader, and
// one its loader answers needs no value here. Build, sign and attach calls
// refuse it: §4.6 is a verifier's step.
//
// Approve a @context only if it gives the dates the IRIs of the W3C contexts,
// and use a challenge and a domain to keep a presentation from being used
// again.
func WithKnownContexts(contexts ...interface{}) PresentationOpt {
	return func(p *presentationOptions) {
		p.knownContexts = append(p.knownContexts, contexts...)
	}
}

// WithCheckExpiration refuses a presentation outside the validity period it
// states, at the current time widened by WithLeeway: validFrom/validUntil and
// issuanceDate/expirationDate, each when present (VCDM 1.1 §4.10 defines no
// date for a presentation; did-jwt-vc writes the second pair). A date member
// that is there but is not a date-time string is an error; one without a time
// zone is read as UTC. A JWT's or CWT's nbf and exp (RFC 7519 §4.1.4,
// §4.1.5), the JWT of a JwtProof2020 proof included, are checked on every
// Verify, with or without this option. On a parse without a proof check this
// option reads them only on a VC 1.1 JWT and a JwtProof2020 proof, where exp
// is the document's expirationDate (VCDM 1.1 §6.3.1); on vp+jwt, vp+sd-jwt
// and vp+cose they bound the signature, not the document (VC-JOSE-COSE
// §3.3.3; §3.1.3, which is non-normative, says the same of JOSE), and only
// Verify reads them. A Data Integrity proof's expires bounds the proof too and
// is read by Verify alone.
//
// Where the embedded credentials are verified, each is held to its own validity
// period as vc.WithCheckExpiration says. To accept one outside it, for example
// a diploma whose period has ended, pass vc.WithSkipExpirationCheck through
// WithVCValidation. That lifts only the dates of the credential itself. Every
// Verify still checks the exp and nbf of a JWT, a CWT or a JwtProof2020 proof
// (a VC 1.1 JWT carries its expirationDate there), the expires of a Data
// Integrity proof, the expires of the issuer's key and, under
// vc.WithCheckRevocation, the dates of a status list.
func WithCheckExpiration() PresentationOpt {
	return func(p *presentationOptions) {
		p.isCheckExpiration = true
	}
}

// WithLeeway tolerates clock skew between holder and verifier. It widens by d,
// on both sides, these checks against the current time: validFrom/validUntil
// and issuanceDate/expirationDate, the nbf/exp of the JWT or of a JwtProof2020
// proof's JWT, the CWT nbf/exp of a vp+cose presentation, and the expires of a
// Data Integrity proof. It turns no check on by itself. Zero, the default, compares exactly; a negative d counts as
// zero. With WithVCValidation the same leeway reaches the embedded credentials,
// unless a vc.WithLeeway passed there says otherwise. Other time checks keep
// their own rule, for example the iat, nbf and exp of an SD-JWT key binding JWT
// (WithKBJWTClockSkew), the dates of a status list credential (a fixed
// one-minute skew), and the expires and revoked times of the signing key in the
// DID document (CID 1.0 §2.2). A large d also keeps an expired presentation
// usable for that long, so keep it to the skew you expect.
func WithLeeway(d time.Duration) PresentationOpt {
	return func(p *presentationOptions) {
		p.leeway = max(d, 0)
	}
}

// WithChallenge (signing) binds the presentation proof to the nonce the
// verifier issued, so the presentation cannot be replayed. It is signed as part
// of the proof configuration (VC DI ECDSA 1.0 §3.2.5). JWT: nonce claim, set by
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
// A JWT or CWT presentation signed without it has no aud, and a verifier
// that names itself with WithExpectedDomain refuses it. Given in the same
// call as WithVCValidation, it
// is the audience the carried credentials are checked for: one whose aud is
// present must list it, as it must for the verifier (RFC 7519 §4.1.3). A
// domain given in an earlier call is not read back.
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
// An empty challenge is refused with jose.ErrInvalidArgument, before a context
// is loaded or a DID resolved: it is a nonce the verifier lost, and leaving the
// option out is how to check none.
// A proof that does not sign its challenge answers none, so it is refused with
// ErrChallengeUnsigned before the comparison: the hex proofValue of SDK v1.10.0
// and earlier, and the JsonWebSignature2020 proof of v1.8.0 to v1.15.1 that
// WithLegacyDocuments accepts. The holder makes a new presentation and signs it
// with a current release, since a proof added to the old one leaves the old proof
// there; WithAcceptUnsignedChallenge accepts the proof as it is.
//
// On a JSON-LD proof other than JwtProof2020 this shows that the owner of
// proof.verificationMethod answered, not that this is holder: whoever holds the
// presentation can sign it again under a DID of their own. Pass
// WithRequireHolderMatch too to require a proof by holder.
//
// If WithAcceptKey or WithAcceptRevokedKeys accepts a revoked key, whoever holds
// that key can answer a fresh challenge too. To accept old issuer keys only, pass
// the rule through WithVCValidation.
//
// A signing call compares nothing with it, as with every verify-only option; use
// WithChallenge there.
func WithExpectedChallenge(challenge string) PresentationOpt {
	return func(p *presentationOptions) {
		p.expectedChallenge = challenge
		p.expectsChallenge = true
		p.isVerifyProof = true
	}
}

// WithExpectedDomain (verifying) names this verifier, and requires every
// verified proof to carry it; a missing or different value fails verification
// with ErrDomainMismatch: the aud of a presentation secured as a JWT or CWT
// (vp+jwt, vp+sd-jwt, VC 1.1 JWT, vp+cose, a JwtProof2020 proof), the
// proof.domain of a Data Integrity one (Data Integrity 1.0 §4.4). An aud may
// list other audiences beside this one; a proof.domain must name this one alone,
// as §4.4 compares the two as sets. An empty domain is refused with
// jose.ErrInvalidArgument and ErrAudienceUnbound, before a context is loaded or a
// DID resolved: it is an identity the verifier lost, and leaving the option out
// is how to name none.
//
// aud is optional (RFC 7519 §4.1.3); naming the verifier is how it asks for the
// binding RFC 8725 §3.9 describes. Without this option a presentation that
// carries aud fails with ErrAudienceUnbound, since that aud must name a
// verifier that has not said who it is. It is also passed to every embedded
// credential as vc.WithExpectedAudience, unless WithVCValidation sets one.
//
// Implies WithVerifyProof, since the domain is only trustworthy on a verified
// proof. A proof that does not sign its domain is refused with
// ErrChallengeUnsigned, and a JSON-LD proof other than JwtProof2020 does not show
// that holder answered: see WithExpectedChallenge.
//
// A signing call compares nothing with it, as with every verify-only option; use
// WithDomain there.
func WithExpectedDomain(domain string) PresentationOpt {
	return func(p *presentationOptions) {
		p.expectedDomain = domain
		p.expectsDomain = true
		p.isVerifyProof = true
	}
}

// WithRequireAudience (verifying) requires a presentation to be bound to this
// verifier, and must be paired with WithExpectedDomain to say who that is;
// alone it fails with ErrAudienceUnbound, before any DID is resolved, rather
// than appearing to enforce something. The binding itself comes from
// WithExpectedDomain, which refuses a presentation with no aud or
// proof.domain; this option makes forgetting it an error, since without it
// such a verifier accepts a presentation that names no verifier. With
// WithAcceptUnsignedChallenge beside it, a presentation can name this verifier
// without its holder having said so.
func WithRequireAudience() PresentationOpt {
	return func(p *presentationOptions) {
		p.requireAudience = true
		p.isVerifyProof = true
	}
}

// ErrSignerNotHolder is wrapped by the error Verify returns under
// WithRequireHolderMatch when a JSON presentation has no proof made by its
// holder or names none, or when a token names neither holder nor iss.
var ErrSignerNotHolder = errors.New("the presentation is not signed by its holder")

// WithRequireHolderMatch (verifying) requires a JSON presentation to carry a
// proof made by its holder: the DID of one proof's verificationMethod must be
// holder, letter for letter, and the proofs of other DIDs beside it must
// verify as well (VC Data Integrity 1.0 §2.6, §2.1.1). With
// WithProofVerificationMethod the selected proof is the one compared. A
// presentation that names no holder is refused too, though VCDM 2.0 §4.13
// makes holder optional. Without this option Verify does not compare the two,
// and holder is only what the presenter wrote.
//
// Under WithLegacyDocuments a hex proof by holder is not enough to know that
// holder made the presentation (see there): pass WithExpectedChallenge too,
// without WithAcceptUnsignedChallenge.
//
// On a JWT, vp+sd-jwt or COSE presentation and on a JwtProof2020 proof the document
// of the holder, or of iss when the token names no holder, must always list the
// key, and for JwtProof2020 define it too. One that names neither is signed by the
// identifier before the "#" of the kid in its signed header: Verify accepts it, and
// this option refuses it. A token whose iss
// alone names the signer passes, so a caller that reads holder must still check
// that it is not empty. A vp+sd-jwt that may be withholding its holder is refused.
//
// It does not compare holder with the subject of any credential. A constructor or
// a signing call refuses it with ErrOptionNotApplicable.
func WithRequireHolderMatch() PresentationOpt {
	return func(p *presentationOptions) {
		p.requireHolderMatch = true
		p.isVerifyProof = true
	}
}

// WithAcceptUnsignedChallenge (verifying) accepts, beside WithExpectedChallenge
// or WithExpectedDomain, a proof that does not sign the challenge and the domain
// (ErrChallengeUnsigned). The two values are still compared, but anyone who holds
// the presentation can write them, so anyone who holds it can replay it, to this
// verifier and to others. It is for a caller that prevents replay in another way
// or knows its presenter, and it turns no other check off: an old
// JsonWebSignature2020 proof still needs WithLegacyDocuments.
// WithRequireHolderMatch is no such way: a replayed presentation still carries
// its holder's old proof. Beside WithLegacyDocuments not even an old
// presentation is needed: a credential with a hex proof can be sent as a
// presentation by its issuer.
//
// It concerns the presentation's own JSON-LD proofs. Verify and the Parse
// functions accept it on every format, so one option list can serve
// presentations of several; a constructor or a signing call refuses it with
// ErrOptionNotApplicable.
func WithAcceptUnsignedChallenge() PresentationOpt {
	return func(p *presentationOptions) {
		p.acceptsUnsignedChallenge = true
	}
}

// needsSignedChallenge reports whether a proof must sign its challenge and
// domain: the caller compares one of them and did not waive the signature.
func (o *presentationOptions) needsSignedChallenge() bool {
	return (o.expectedChallenge != "" || o.expectedDomain != "") && !o.acceptsUnsignedChallenge
}

// requireVerifier refuses the expectations that name nothing to compare with: an
// empty WithExpectedChallenge, which would check no nonce, an empty
// WithExpectedDomain, which would compare no proof.domain and accept a token
// without aud, and WithRequireAudience without WithExpectedDomain, where the
// caller asked for a presentation bound to it without saying who it is. It reads
// only the options, so every route calls it before loading a context, resolving
// a DID or checking a signature.
func requireVerifier(options *presentationOptions) error {
	if options.expectsChallenge && options.expectedChallenge == "" {
		return fmt.Errorf("%w: WithExpectedChallenge needs a non-empty challenge: pass the one issued to the holder, or leave the option out to check none", jose.ErrInvalidArgument)
	}
	if options.expectsDomain && options.expectedDomain == "" {
		return fmt.Errorf("%w: WithExpectedDomain was given an empty domain: %w", jose.ErrInvalidArgument, ErrAudienceUnbound)
	}
	if options.requireAudience && options.expectedDomain == "" {
		return ErrAudienceUnbound
	}
	return nil
}

// WithResolver sets the resolver DIDs are read with: the holder's, those of other
// parties whose keys its document lists, the one whose key a JSON presentation or a token
// without a holder names, and those the embedded credentials need. Of
// this option and WithBaseURL the later one is used. A nil interface changes nothing.
func WithResolver(resolver verificationmethod.ResolverProvider) PresentationOpt {
	return func(p *presentationOptions) {
		p.didSource.UseResolver(resolver)
	}
}

// WithJSONLDLimits bounds the JSON-LD work verifying the presentation can
// cause, that of the proof and that of the conformance check, as
// vc.WithJSONLDLimits does for a credential, and is passed on to each
// embedded credential verified along with it. A document over a limit is
// refused with processor.ErrTooManyValues, processor.ErrPathsTooLong or
// processor.ErrTooManyScopedContextUses. The godoc of vc.WithJSONLDLimits says how to
// choose the numbers, and which contexts to check before Verify.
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
// verifiableCredential, nonce, iat, validFrom and validUntil. So is a
// top-level path: the builder writes no exp or nbf, and Verify refuses a
// presentation lacking them once a top-level digest is withheld. Only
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
// key binding is refused: a vp+sd-jwt with cnf came and neither WithKBJWT nor
// WithKBJWTNotRequired was given, or WithKBJWT was given and the KB-JWT is
// missing or does not verify (RFC 9901 §7.3 steps 2 and 5).
var ErrKeyBinding = kbjwt.ErrKeyBinding

// WithKBJWT (verifying) requires a Key Binding JWT (RFC 9901 §7.3) on a
// vp+sd-jwt presentation. The audience is this verifier's identifier, the nonce
// was given to the holder for this transaction. Pass it to Verify, or to
// ParseJOSEPresentation with the token. A missing KB-JWT or one that does not
// verify is refused with an error wrapping ErrKeyBinding.
//
// Whether Key Binding is required is the verifier's decision, made before it
// verifies and never by what the presenter sent (§9.5). A vp+sd-jwt whose
// signed payload has cnf, the holder key it is bound to, is therefore refused
// until the caller decides: with WithKBJWT, or with WithKBJWTNotRequired.
// Without cnf neither is needed, and a KB-JWT that comes along is not checked.
//
// A cnf the issuer concealed and the presenter did not disclose cannot be seen,
// and without this option such a token is read as one bound to nobody. §9.7 lists
// cnf among the claims issuers should not conceal and tells verifiers not to rely
// on that, so pass WithKBJWT wherever a presenter must prove holding the key: it
// refuses the token. A token that may conceal exp, nbf or aud is refused without
// any option. For cnf that would refuse tokens bound to nobody, and push their
// verifier to WithKBJWTNotRequired, which gives up the check for every token.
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

// WithKBJWTNotRequired (verifying) accepts a vp+sd-jwt that is bound to a
// holder key without proof that its presenter holds that key; a KB-JWT it
// carries is not checked. Anyone who got a copy of the presentation passes then
// (RFC 9901 §9.5), so it is for a caller that is not being presented to, such
// as a holder checking what it received, or that learns who presents in another
// way. It concerns cnf alone and turns no other check off. Verify and the Parse
// functions accept it on every format, so one option list can serve
// presentations of several; WithKBJWT beside it, a constructor or a signing call
// is refused with ErrOptionNotApplicable.
func WithKBJWTNotRequired() PresentationOpt {
	return func(p *presentationOptions) {
		p.kb.NotRequired = true
	}
}

// WithKBJWTMaxAge sets the maximum age of the iat claim in the KB-JWT. The
// default is 5 minutes, and the clock skew comes on top (WithKBJWTClockSkew).
// One KB-JWT passes from the skew before its iat to the age plus the skew after
// it, so remember a used nonce for the age plus twice the skew, 7 minutes by
// default. A negative age is refused. It goes with WithKBJWT:
// a non-zero age without it is refused with ErrOptionNotApplicable, and zero
// means the default.
func WithKBJWTMaxAge(d time.Duration) PresentationOpt {
	return func(p *presentationOptions) {
		p.kb.MaxAge = d
	}
}

// WithKBJWTClockSkew sets the clock skew tolerance for KB-JWT time checks (iat,
// exp, nbf). Not passed, it is 1 minute; zero allows no skew, and a negative
// skew is refused. It goes with WithKBJWT: a non-zero skew without it is
// refused with ErrOptionNotApplicable. WithLeeway does not change it.
func WithKBJWTClockSkew(d time.Duration) PresentationOpt {
	return func(p *presentationOptions) {
		p.kb.ClockSkew = &d
	}
}

// signingOptions returns opts for a signing call, minus proof verification:
// there is no signature to verify before signing, and the signing paths check
// the fresh signature against the verification method's key. The other
// options (expiration, embedded VC validation) check the content, so they run
// before the signer is called. The verify-only WithExpectedChallenge and
// WithExpectedDomain are cleared too: the embedded credentials are checked for
// the domain this call signs for, not for one a verifier would expect. The
// three-index slice makes append allocate, so the caller's slice is never
// written to.
func signingOptions(opts []PresentationOpt) []PresentationOpt {
	return append(opts[:len(opts):len(opts)], func(p *presentationOptions) {
		p.isVerifyProof = false
		p.expectedChallenge, p.expectsChallenge = "", false
		p.expectedDomain, p.expectsDomain = "", false
	})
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
		verificationMethodKey: "",
	}

	for _, opt := range opts {
		opt(options)
	}

	options.resolver = options.didSource.Resolver(config.BaseURL)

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
		return nil, fmt.Errorf("presentation is empty: %w", jose.ErrMalformed)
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

	return nil, fmt.Errorf("failed to parse presentation: not a valid JSON, JWT, or COSE presentation: %w", jose.ErrMalformed)
}

// ParsePresentationWithValidation parses a presentation into a Presentation with validation.
// It adds opts to WithVCValidation and WithVerifyProof. A presentation secured
// as a JWT or CWT that carries aud needs WithExpectedDomain, a vp+sd-jwt with
// cnf WithKBJWT or WithKBJWTNotRequired, and a vc+sd-jwt with cnf inside the
// presentation the same option of vc, through WithVCValidation.
func ParsePresentationWithValidation(rawPresentation []byte, opts ...PresentationOpt) (Presentation, error) {
	return ParsePresentation(rawPresentation, append([]PresentationOpt{WithVCValidation(), WithVerifyProof()}, opts...)...)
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
