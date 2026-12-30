package vc

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/sdjwt"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	coseinternal "github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/internal/credschema"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didmemo"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didsource"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/kbjwt"
	"github.com/pilacorp/go-credential-sdk/credential/internal/keyrule"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcknown"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// ErrSDJWTRequiresJOSE is returned when selective disclosure is asked of the VC
// 1.1 JWT path, which does not support it (#100): by NewJWTCredential given a
// WithSD* option or contents that already carry SD-JWT digests, by
// ParseJWTCredential given a token that carries SD-JWT machinery or arrives in
// the "~" combined form, and by JWTCredential.Present.
//
// SD-JWT over VC 1.1 was never a format anyone else could read: its header said
// typ "JWT", so a verifier outside this SDK had no way to know the token carried
// disclosures. Selective disclosure goes through vc+sd-jwt, the media type
// VC-JOSE-COSE defines for it: issue with NewJOSECredential, parse with
// ParseJOSECredential.
var ErrSDJWTRequiresJOSE = errors.New(
	"selective disclosure is supported only as vc+sd-jwt; use NewJOSECredential / ParseJOSECredential")

// ErrTooManyStatusLists is returned, wrapped with the counts, when a
// credential's credentialStatus names more status lists than
// WithMaxStatusLists allows.
var ErrTooManyStatusLists = errors.New("too many status lists")

// errNilCredential is what every method that returns an error answers on a nil
// credential, such as one kept after the error of New or Parse was ignored.
var errNilCredential = fmt.Errorf("%w: credential is nil", jose.ErrInvalidArgument)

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

// Credential is the consumer-facing contract: read, verify, and output. Signing
// and selective disclosure live on the concrete credential types.
type Credential interface {
	Verify(opts ...CredentialOpt) error
	// Serialize returns the signed credential in its native format: the token
	// string (JWT, JOSE), the JSON object with proof (JSON), or the COSE_Sign1
	// bytes as a []byte (COSE). GetType names the format.
	Serialize() (any, error)

	// Hash returns the SHA-256 hash (hex-encoded) of the full credential,
	// including proof/signature. Hash identifies these exact token bytes; for
	// a vc+sd-jwt that is the SD-JWT it carries, without a KB-JWT, so adding
	// one leaves the hash unchanged.
	// The holder of a credential can often write it so that it still verifies
	// and has another Hash (an ECDSA signature has a second valid form, for
	// example), so do not take a Hash that matches no stored one for a
	// different credential, one you issued included. JSONCredential.Hash
	// gives the JSON-LD cases.
	// LegacyHash returns the value SDK v1.15.1 and earlier gave.
	Hash() (string, error)

	GetContents() ([]byte, error)

	GetType() string

	// ExtractField returns a field by dot-notation path, or nil if absent.
	ExtractField(path string) any
}

// CredentialData represents credential data in JSON format (suitable for both JWT and JSON credentials).
type CredentialData jsonmap.JSONMap

// CredentialContents represents the structured contents of a Credential.
//
// RenderMethods is signed with the rest of the credential. With ecdsa-sd-2023,
// pass "/renderMethod" as a mandatory pointer, and any other object that has the
// digest of a template or render method, or the holder can drop or trim them and
// the derived proof still verifies. In a vc+sd-jwt, make none of these
// selectively disclosable.
//
// Context is kept in the order given. When some term is defined by no context,
// VCDM 2.0 §5.2 requires undefined-terms/v2 as the last entry: put it last, and
// a context the SDK adds while signing goes before it.
type CredentialContents struct {
	Context          []interface{}  `json:"context,omitempty"`          // JSON-LD contexts
	ID               string         `json:"id,omitempty"`               // Credential identifier
	Types            []string       `json:"type,omitempty"`             // Credential types
	Issuer           string         `json:"issuer,omitempty"`           // Issuer identifier
	ValidFrom        time.Time      `json:"validFrom,omitempty"`        // validFrom (VCDM 2.0); zero for a VCDM 1.1 credential
	ValidUntil       time.Time      `json:"validUntil,omitempty"`       // validUntil (VCDM 2.0); zero for a VCDM 1.1 credential
	CredentialStatus []Status       `json:"credentialStatus,omitempty"` // Credential status entries
	Subject          []Subject      `json:"subject,omitempty"`          // Credential subjects
	Schemas          []Schema       `json:"schemas,omitempty"`          // Credential schemas
	TermsOfUse       []TermsOfUse   `json:"termsOfUse,omitempty"`       // Terms of use policies
	RenderMethods    []RenderMethod `json:"renderMethod,omitempty"`     // W3C render methods
}

// Status represents the credentialStatus field as per W3C Verifiable Credentials.
type Status struct {
	ID                   string `json:"id,omitempty"`
	Type                 string `json:"type"`
	StatusPurpose        string `json:"statusPurpose,omitempty"`
	StatusListIndex      string `json:"statusListIndex,omitempty"`
	StatusListCredential string `json:"statusListCredential,omitempty"`
}

// Subject represents the credentialSubject field.
type Subject struct {
	ID           string                 `json:"id,omitempty"`           // Subject identifier
	CustomFields map[string]interface{} `json:"customFields,omitempty"` // Additional subject data
}

// Schema represents a credential schema with an ID and type.
type Schema struct {
	ID   string `json:"id,omitempty"`   // Schema identifier
	Type string `json:"type,omitempty"` // Schema type
}

// TermsOfUse represents a termsOfUse entry as per W3C Verifiable Credentials.
type TermsOfUse struct {
	ID   string `json:"id,omitempty"` // Policy identifier
	Type string `json:"type"`         // Policy type
}

// Decoy specifies where and how many decoy digests to add for SD-JWT privacy.
type Decoy = sdjwt.DecoyConfig

// SchemaLoaderFunc returns the JSON Schema document at schemaID: the id of a
// credentialSchema entry as the credential writes it, or a URL that such a
// schema names in $ref or $schema.
type SchemaLoaderFunc func(schemaID string) ([]byte, error)

// CredentialOpt configures credential processing options.
//
// One option type serves constructors, Parse, signing and verification. Where
// an option cannot take effect and dropping it would give the caller something
// other than what they asked for, the call refuses it with
// ErrOptionNotApplicable before doing any work: the kid and the SD-JWT options
// once the token is built, the KB-JWT options outside verification of a
// vc+sd-jwt, WithConfirmationKey outside NewJOSECredential, WithReplaceProof on
// JSON-LD. Other options are still ignored where they do not apply (e.g.
// WithVerificationMethodKey on NewJSONCredential, which only signing reads);
// refusing them now could break running callers.
//
// A nil option is refused with jose.ErrInvalidArgument by every call.
//
// TODO(opts): split into per-operation option sets.
type CredentialOpt func(*credentialOptions)

// credentialOptions holds configuration for credential processing.
type credentialOptions struct {
	isValidateSchema       bool
	isCheckSchemaFormat    bool // has isValidateSchema check format under every draft
	isVerifyProof          bool
	isCheckExpiration      bool
	leeway                 time.Duration
	isCheckRevocation      bool
	acceptLegacyStatusList bool
	legacyDocuments        bool
	// knownContexts are the @context values WithKnownContexts approves.
	knownContexts           []interface{}
	didSource               didsource.Source // decides resolver, below
	verificationMethodKey   string
	sdDisclosures           []string
	sdSelectivePaths        []string
	sdAlg                   string
	sdShuffle               bool
	sdDecoys                []sdjwt.DecoyConfig
	loadedSchemaLoader      SchemaLoaderFunc
	resolver                verificationmethod.ResolverProvider
	proofVerificationMethod string
	replaceProof            bool
	// kb is the KB-JWT policy WithKBJWT and its companions set (RFC 9901 §7.3).
	kb kbjwt.Policy
	// confirmationKey (issuing): the holder's public key to put in cnf.jwk
	// (RFC 9901 §4.1.2, RFC 7800 §3.2), binding the credential to the holder
	// for KB-JWT. Set by WithConfirmationKey.
	confirmationKey crypto.PublicKey
	// bindHolder records that WithConfirmationKey was passed, so a nil key is
	// refused instead of issuing a bearer credential.
	bindHolder bool
	// keyRule is what WithAcceptKey and WithAcceptRevokedKeys say.
	keyRule keyrule.Rule
	// expectedProofPurpose overrides the assertionMethod a VC verifier expects.
	expectedProofPurpose string
	// expectedAudience is this verifier's identity, compared with the aud of
	// a credential secured as a JWT or CWT and of a JwtProof2020 status list.
	// Set by WithExpectedAudience.
	expectedAudience string
	// issuerMatchWaived lets the proofs of a JSON credential all be by DIDs
	// other than its issuer.
	issuerMatchWaived bool
	// maxProofs caps the proofs a JSON-LD credential may carry; 0 means no cap.
	maxProofs int
	// jsonldLimits bounds the JSON-LD work Verify lets a document cause.
	jsonldLimits processor.JSONLDLimits
	// contextLoader returns the contexts the SDK does not bundle.
	contextLoader processor.ContextLoaderFunc
	// maxStatusLists caps the status lists WithCheckRevocation fetches; 0 means no cap.
	maxStatusLists int
	// statusListIssuers maps a credential issuer to list issuers trusted for
	// its credentials besides itself.
	statusListIssuers map[string][]string
	// statusListHTTPClient fetches status lists; nil means the package default.
	statusListHTTPClient *http.Client
	// didTable, when set, wraps the resolver the options end with, so the
	// credentials of one presentation resolve each DID once (didmemo).
	didTable *didmemo.Table
}

func init() {
	didmemo.CredentialOption = func(t *didmemo.Table, fallback verificationmethod.ResolverProvider) any {
		return CredentialOpt(func(c *credentialOptions) {
			c.didTable = t
			c.didSource.UseFallback(fallback)
		})
	}
	vcknown.Contexts = func(vcOpts any) []interface{} {
		opts, _ := vcOpts.([]CredentialOpt)
		return readOptions(opts).knownContexts
	}
	vcknown.Loader = func(vcOpts any) processor.ContextLoaderFunc {
		opts, _ := vcOpts.([]CredentialOpt)
		return readOptions(opts).contextLoader
	}
}

// WithReplaceProof (signing) lets a signing call replace a signature the
// credential already carries. Without it, signing something already signed is
// refused.
//
// A JWT holds one signature, so there is no way to add a second: the first is
// gone either way. The option exists so that losing it is a choice. The new
// signature differs from the old one even over identical claims (ECDSA draws a
// fresh nonce), so the token's bytes and its Hash() change with it — which
// matters wherever Hash() is a key, as it is for on-chain anchoring.
//
// JSON-LD credentials append proofs rather than replacing them, so their
// signing calls refuse the option instead of ignoring it.
func WithReplaceProof() CredentialOpt {
	return func(c *credentialOptions) {
		c.replaceProof = true
	}
}

// refuseOverwrite stops a JWT signing call from replacing a signature the
// credential already carries, unless the caller passed WithReplaceProof.
//
// Signing with a wrong key or on a parsed token (no key bound) already fails,
// because signingKey.Accept checks the fresh signature before it is stored.
// What went through in silence was the other case: signing again with the right
// key succeeded, and Hash() changed. Shared by the VC 1.1 JWT and the vc+jwt
// credential, which both hold exactly one signature.
func refuseOverwrite(current string, options *credentialOptions) error {
	if current == "" || options.replaceProof {
		return nil
	}
	return fmt.Errorf(
		"credential is already signed; signing again would replace that signature — pass WithReplaceProof to do so deliberately")
}

// WithExpectedProofPurpose tells Verify to expect this proof purpose instead of
// assertionMethod. Data Integrity 1.0 §4.4 requires the comparison: a proof
// that names another purpose is refused even when the key is granted that
// other purpose. A JwtProof2020 proof has no proofPurpose: its JWT must carry
// the vc claim, which only assertionMethod accepts. A credential secured as a
// JWT or COSE_Sign1 has none either, and its key is always one listed under
// assertionMethod: another purpose is refused there, wrapping
// ErrOptionNotApplicable and jsonmap.ErrProofPurposeMismatch. An empty purpose
// leaves the default in place. A Parse function needs WithVerifyProof beside it
// and returns ErrOptionNotApplicable otherwise.
func WithExpectedProofPurpose(purpose string) CredentialOpt {
	return func(c *credentialOptions) {
		if purpose == "" {
			return
		}
		c.expectedProofPurpose = purpose
	}
}

// diProofPurpose is the purpose a VC verifier compares with proof.proofPurpose.
func (o *credentialOptions) diProofPurpose() string {
	if o.expectedProofPurpose != "" {
		return o.expectedProofPurpose
	}
	return "assertionMethod"
}

// WithExpectedAudience (verifying) names this verifier, for a credential
// secured as a JWT or CWT (vc+jwt, vc+sd-jwt, VC 1.1 JWT, vc+cose, a
// JwtProof2020 proof). RFC 7519 §4.1.3 makes a verifier refuse a token whose
// aud does not name it, so a credential that carries aud is refused unless
// aud lists this value, compared byte for byte; without the option, any aud
// is refused. A credential without aud is not affected. Refusals wrap
// jwt.ErrAudience (jose/jwt). Implies WithVerifyProof, since aud is only
// trustworthy on a verified proof. The status lists the credential points to
// get the same rule: one secured by a JwtProof2020 proof whose aud does not
// list this value is refused. vp.WithExpectedDomain passes its value here for
// every embedded credential. It writes no aud: a constructor, a signing call
// or AddCustomProof refuses it with ErrOptionNotApplicable.
func WithExpectedAudience(audience string) CredentialOpt {
	return func(c *credentialOptions) {
		c.expectedAudience = audience
		c.isVerifyProof = true
	}
}

// WithProofVerificationMethod restricts proof verification to the single proof
// bound to the given verification method URL (e.g. "did:example:issuer#key-2").
// By default all proofs in the set must verify; with this option only the
// selected proof is checked. A credential secured as a JWT or COSE_Sign1 has
// one signature and no proof to select, so Verify refuses the option there with
// ErrOptionNotApplicable; to accept one key only, pass WithResolver a resolver
// whose documents list that key alone. An empty vm selects no proof, as if the
// option were left out. It does not turn the proof check on: a Parse function
// needs WithVerifyProof beside it and returns ErrOptionNotApplicable otherwise.
// With WithCheckExpiration in place of WithVerifyProof it is accepted, and says
// whose exp and nbf count when the credential carries JwtProof2020 proofs: that
// checks dates only, no signature. AddCustomProof does not read it.
func WithProofVerificationMethod(vm string) CredentialOpt {
	return func(c *credentialOptions) {
		c.proofVerificationMethod = vm
	}
}

// WithMaxProofs makes Verify refuse a JSON-LD credential that carries more
// than n proofs, before any DID is resolved. A verifier that serves untrusted
// callers sets the most proofs its credentials carry. The count is of the
// whole credential, also with WithProofVerificationMethod. The same cap
// applies to each status list credential that Verify fetches with
// WithCheckRevocation. n <= 0 leaves the proof sets unbounded, which is the
// default. JwtProof2020 proofs whose JWT names no kid try at most 16 keys in
// all across the credential's proof set, whatever this cap. A JWT credential
// holds one signature, so the cap applies to it only through its status lists.
func WithMaxProofs(n int) CredentialOpt {
	return func(c *credentialOptions) {
		c.maxProofs = n
	}
}

// WithBaseURL sets the URL DIDs are read from over HTTP: the issuer's, those of
// other parties whose keys its document lists, the one whose key a proof on a JSON
// credential names and, under WithCheckRevocation, the same for the status lists. Of this option
// and WithResolver the later one is used. An empty baseURL, as from a setting
// that was lost, does not replace a source given before it; when none is given,
// every DID lookup fails with jose.ErrInvalidArgument and does not fall back to
// the default, the URL given to Init.
func WithBaseURL(baseURL string) CredentialOpt {
	return func(c *credentialOptions) {
		c.didSource.UseURL(baseURL)
	}
}

// WithVerificationMethodKey pins the signing method by ID or fragment.
// Use "#key-2" to force a fragment. A pin containing "://" can name another
// method. For a bare URN, token builders prefer an existing fragment
// (see verificationmethod.NormalizeVerificationMethodURL).
//
// Without a pin the SDK selects a method listed for assertionMethod in the
// issuer's document using verificationmethod.SelectDefaultSigningVM or,
// for VC-JOSE-COSE formats, verificationmethod.SelectDefaultJOSESigningVM.
//
// The cryptosuite is chosen from the bound VM's key type. If the DID holds keys
// on two curves (secp256k1 and P-256), pin the VM here: otherwise the selected
// VM may not be your signer's, and signing fails.
//
// On a JSON credential a full DID URL may name a key of another DID, to add that
// party's proof. Verify refuses the credential with ErrSignerNotIssuer unless the
// issuer signs it too or the verifier passes WithIssuerMatchNotRequired. A JWT,
// SD-JWT or COSE credential is signed by its issuer alone: Verify refuses one
// signed with the key of another DID unless the issuer's own document lists that
// key for assertionMethod. That key, a key of an issuer that is not a DID,
// and one whose id has no "#" must be a JsonWebKey with only publicKeyJwk
// (VC-JOSE-COSE §4.2). A type mismatch wraps verificationmethod.ErrMethodNotFound.
// If the key is also revoked, signing reports verificationmethod.ErrKeyRevoked
// first, while Verify checks type first. A VC 1.1 JWT takes any type.
//
// For JSON credentials pass it to AddProofByProvider / AddProof; the
// constructors and Parse functions ignore it (see the TODO on CredentialOpt).
// For JWT credentials pass it to NewJWTCredential, which builds the header
// from it; the JWT signing calls refuse it, since the kid is already fixed.
// AddCustomProof (JSON or JWT) refuses it too: the proof arrives signed.
func WithVerificationMethodKey(key string) CredentialOpt {
	return func(c *credentialOptions) {
		if key == "" {
			return
		}
		c.verificationMethodKey = key
	}
}

// ErrNoSchemaLoader is the error of WithSchemaValidation for a credential that
// names a schema when WithSchemaLoader is not given.
var ErrNoSchemaLoader = errors.New("the SDK does not fetch schemas; pass a loader that returns it (WithSchemaLoader)")

// ErrSchemaMismatch is the error of WithSchemaValidation for a credential that
// does not conform to a schema it names. Any other error of the option means
// that it could not be judged, as VC JSON Schema §4.2 tells Failure from
// Indeterminate. A reference without end counts as a branch that failed
// under not or if, and in anyOf, oneOf or contains when what else matches is
// enough.
var ErrSchemaMismatch = credschema.ErrMismatch

// WithSchemaValidation holds the credential to the JSON Schemas its
// credentialSchema names, at build, parse and Verify, drafts 4 to 2020-12. One
// without $schema is read as draft-07, which ignores the keywords of later
// drafts; VC JSON Schema §4 says that such a schema MUST NOT be processed, so
// refuse it in the loader to follow that. format is checked under drafts 4, 6
// and 7; WithCheckSchemaFormat has it checked under the later ones too. A
// document nested deeper than 64 levels is refused. An entry is read as a JSON
// Schema whatever its type, except in a vc+jwt, vc+sd-jwt or vc+cose credential,
// where one of a type other than JsonSchema and JsonSchemaValidator2018 passes
// unread (VC-JOSE-COSE §5.4: a type that is not understood "MUST be ignored");
// there, a verifier that requires a schema checks the types itself.
//
// If a meta-schema has a $vocabulary, the keywords of a vocabulary that it does
// not list itself are not checked, also when it refers to the meta-schema of
// that vocabulary by $ref (JSON Schema 2020-12 Core §8.1.2.2); format with
// WithCheckSchemaFormat is the exception. In a meta-schema that lists the core
// vocabulary with true, a vocabulary of its own draft listed with false counts
// as with true, except format in 2019-09 (Validation §7.2.2): the value "has no
// impact if the implementation understands the vocabulary" (2020-12 Core
// §8.1.2), and 2019-09 (Core §8.1.2) gives it a meaning only for one that does
// not recognize it. The SDK does not know any other vocabulary, nor
// Hyper-Schema: with false it ignores it, with true the schema cannot be used.
//
// Keep what $ref names in definitions, or from 2019-09 on in $defs. A part with
// its own $id and $schema that stands elsewhere, such as under components, can
// be read under the $schema of the document around it when a $ref leads into
// its middle, and not the same way every time. format is the exception: where
// it applies, it follows the part's own $schema.
//
// pattern is a Go regular expression: a schema that uses lookahead, a
// backreference or \u0041 is refused; for the last, write the character itself,
// with a backslash before it if it has a meaning in a pattern.
//
// On a JSON-LD credential, list in required every claim a schema constrains: a
// rule holds only for a member that is there by its name, and the proof does not
// fix the name of a claim no bundled context defines.
//
// The option needs WithSchemaLoader: the SDK fetches no schema
// (ErrNoSchemaLoader). With WithVerifyProof, and in Verify, it runs once the
// proof holds. A credential that does not conform is ErrSchemaMismatch; the
// error names the members that do not match and the keyword, never their values.
func WithSchemaValidation() CredentialOpt {
	return func(c *credentialOptions) {
		c.isValidateSchema = true
	}
}

// WithCheckSchemaFormat has WithSchemaValidation, without which it does nothing,
// check format under every draft. Without it, format in a schema of draft 2019-09
// or 2020-12 is an annotation that every value passes, unless the schema names a
// meta-schema whose $vocabulary has format with the value true (2019-09) or
// format-assertion (2020-12) with true, or with false beside the core vocabulary:
// JSON Schema Validation 2020-12 §7.2.1 requires that default ("MUST be disabled
// by default"), and the meta-schema of 2019-09 has it too (§7.2.2). Drafts 4, 6
// and 7 leave it to the implementation, and the SDK checks format under them with
// or without this option.
//
// So without it a malformed value is not refused, such as the email that VC
// JSON Schema §4.2.2 shows as a failure, and a oneOf, not, if or contains
// cannot tell values apart by format: a oneOf over the formats ipv4 and ipv6
// refuses every string, since each matches both.
//
// Pass it when a 2019-09 or 2020-12 schema you accept states a format you rely
// on, or state the rule with a keyword that is always checked, such as pattern.
// It holds for every schema of the credential. idn-email and idn-hostname are
// checked only where such a $vocabulary turns the check on, not by this option. A
// name the SDK does not know is not checked; under format-assertion a schema that
// applies one, itself, behind a $ref or in a part with a $dynamicAnchor, cannot be
// used (§7.2.3), with or without this option.
//
// No option turns the check off where the schema has it on, which 2019-09
// (Validation §7.2.2) requires: such a schema has to leave format out. A schema
// document reached by $ref follows its own $schema, not that of the schema that
// names it.
//
// # How closely each format is checked
//
// Where a vocabulary has the check on, JSON Schema Validation §7.2.2 requires
// for every format it defines a "syntactic validation" that some values fail,
// calls that requirement "intentionally vague and permissive", and wants the
// degree documented. Every defined format has such a check:
//
//   - date, ipv6, uuid, json-pointer and relative-json-pointer: we know of no
//     malformed value that passes.
//   - date-time and time: a sign in place of the first digit of an hour,
//     minute, second or offset, such as +1:00:00Z, and a leap second on any
//     day pass.
//   - duration: a unit may be left out in the middle, as in P1Y2D.
//   - ipv4: a number may have a sign.
//   - hostname: ASCII only, a dot at the end allowed; what stands behind xn--
//     is not decoded.
//   - idn-hostname: also takes the dots U+3002, U+FF0E and U+FF61. A label may
//     hold what RFC 5892 §2.1 counts as letter or digit, its exceptions and
//     joiners, and code points Go does not know; its A-label has to fit in 63
//     characters. The other rules of IDNA2008 are not applied: normal form,
//     capitals and other disallowed letters, a mark in front, -- in third
//     place, context and Bidi (RFC 5891 §4.2, RFC 5893). A label behind xn--
//     that does not decode, or decodes to what no label can hold, such as a
//     symbol, is refused here, though hostname takes it.
//   - email: what stands before the @ may be empty, a dot may end what stands
//     behind it, and text in quotes is not checked further.
//   - idn-email: wants something on both sides of an @.
//   - uri, uri-reference, iri and iri-reference: read by Go's net/url.
//     Characters a URI has to escape, such as quotes, < and letters that are
//     not ASCII, pass in most places, the host included, and a % that escapes
//     nothing passes in the query and behind a scheme with no /, as in
//     urn:%zz.
//   - uri-template: braces have to come in pairs in the path. Behind a ?, a #
//     or a scheme with no / they are not looked at, and what stands between
//     them is not checked as an expression.
//   - regex: a Go regular expression, so a value with lookahead, lookbehind, a
//     backreference, \u0041, [] or \cA fails, and what only Go knows, such as
//     (?i), passes.
//
// Where the exact form matters, add a pattern.
//
// Some formats also refuse valid values, wherever they are checked. You are
// most likely to meet these: uri-template refuses most expressions with the
// operator /, ? or #, such as {?page}, any in the host, and one with a length
// at the start, such as {id:3} (RFC 6570 §2). email refuses a backslash in a
// quoted local part, and the tag ipv6: in lower case (RFC 5321 §4.1.2, §4.1.3).
// For a claim that can hold such a value, leave format out and write a pattern.
func WithCheckSchemaFormat() CredentialOpt {
	return func(c *credentialOptions) {
		c.isCheckSchemaFormat = true
	}
}

// WithVerifyProof enables proof verification during credential parsing.
// AddProof and AddProofByProvider ignore it. AddCustomProof on a JSON-LD
// credential checks the proof it is given; for one attached to a token, call
// Verify afterwards.
func WithVerifyProof() CredentialOpt {
	return func(c *credentialOptions) {
		c.isVerifyProof = true
	}
}

// WithCheckExpiration refuses a credential outside the validity period it
// states, at the current time widened by WithLeeway: validFrom/validUntil
// (VCDM 2.0 §4.9) and issuanceDate/expirationDate (VCDM 1.1 §4.6, §4.8), each
// when present and whatever @context says. A date member that is there but is
// not a date-time string, empty included, is an error; one without a time
// zone is read as UTC.
//
// Verify, and a Parse function with WithVerifyProof, refuses with
// ErrNotCompactedForm a JSON-LD credential under any proof but a JwtProof2020
// that states an issuanceDate or expirationDate of its own in another object
// with its id, or, without that name at the root, under an IRI whose last part,
// after "#", "/" or ":", is the name.
//
// A JWT's or CWT's nbf and exp (RFC 7519 §4.1.4, §4.1.5), the JWT of a
// JwtProof2020 proof included, are checked on every Verify, with or without
// this option. On a parse without a proof check this option reads them only on
// a VC 1.1 JWT and a JwtProof2020 proof, where exp is the document's
// expirationDate (VCDM 1.1 §6.3.1); on vc+jwt, vc+sd-jwt and vc+cose they
// bound the signature, not the document (VC-JOSE-COSE §3.3.3; §3.1.3, which is
// non-normative, says the same of JOSE), and only Verify reads them. A Data
// Integrity proof's expires bounds the proof too and is read by Verify alone.
func WithCheckExpiration() CredentialOpt {
	return func(c *credentialOptions) {
		c.isCheckExpiration = true
	}
}

// WithSkipExpirationCheck undoes a WithCheckExpiration that comes before it.
// It is for vp.WithVCValidation: a verifier that checks the dates of a
// presentation with vp.WithCheckExpiration passes it to accept credentials
// outside their validity period (VC Data Model 2.0 Appendix A.7 has uses for
// one). It turns off that check alone: the exp and nbf of a JWT or CWT and the
// expires of a Data Integrity proof are still held to on every Verify.
func WithSkipExpirationCheck() CredentialOpt {
	return func(c *credentialOptions) {
		c.isCheckExpiration = false
	}
}

// WithLeeway tolerates clock skew between issuer and verifier. It widens by d,
// on both sides, these checks against the current time: validFrom/validUntil
// and issuanceDate/expirationDate, the nbf/exp of the JWT or of a JwtProof2020
// proof's JWT, the CWT nbf/exp of a vc+cose credential, and the expires of a
// Data Integrity proof. It turns no check on by itself. Zero, the default, compares exactly; a negative d counts as
// zero. Other time checks keep their own rule, for example the iat, nbf and exp
// of an SD-JWT key binding JWT (WithKBJWTClockSkew), the dates of a status list
// credential (a fixed one-minute skew), and the expires and revoked times of
// the signing key in the DID document (CID 1.0 §2.2). A large d also keeps an
// expired credential usable for that long, so keep it to the skew you expect,
// usually seconds.
func WithLeeway(d time.Duration) CredentialOpt {
	return func(c *credentialOptions) {
		c.leeway = max(d, 0)
	}
}

// WithCheckRevocation makes Verify read each BitstringStatusListEntry and
// StatusList2021Entry of credentialStatus and refuse the credential when its
// revocation or suspension bit is set. One status list is fetched and verified
// once, also when it serves several statusPurpose values (Bitstring Status List
// v1.0 §2.2, §3.2 step 5).
//
// The list of a refresh or a message entry is not read: §2.1 says a refresh
// status "does not invalidate the verifiable credential", and a message status
// carries the issuer's own message, such as "rejected", which this SDK does not
// read: a verifier that acts on messages reads the entry itself. Any other
// purpose is refused with credentialstatus.ErrUnsupported, since the SDK cannot
// tell what its bit means.
//
// An entry of any other type is read as a BitstringStatusListEntry, and refused
// with credentialstatus.ErrMalformedValue when it is not one. In a vc+jwt,
// vc+sd-jwt or vc+cose credential it passes unread instead: VC-JOSE-COSE §5.4
// says a type that is not understood "MUST be ignored". There, a verifier that
// requires a status checks the types itself.
//
// An entry has one bit when it states no statusSize (§2.1). A JSON-LD credential
// under any proof but a JwtProof2020 is refused with ErrNotCompactedForm when it
// states a statusSize for an entry in another object with the entry's id, or in
// an entry without that name under an IRI whose last part, after "#", "/" or
// ":", is statusSize. A revocation or suspension entry that such a credential names
// again by its id is read with the values of both places; signing refuses those Verify
// cannot read or cannot tell apart, but not a second list that does not serve
// the purpose of the entry or cannot be fetched, which it does not know. Give
// each entry its own id, one purpose, one list and one index.
//
// With WithLegacyDocuments, do not rely on this check for a JSON-LD credential:
// values read under that option may be unsigned, the status among them, whatever
// the suite of the proof and also when this release signed it. Rely on the status
// only when Verify passes without that option.
//
// A set bit wraps credentialstatus.ErrStatusSet. The other errors of that
// package mean the status could not be read.
//
// Pass it to Verify or a Parse function. A constructor, a signing call or
// AddCustomProof refuses it with ErrOptionNotApplicable: a status is read only
// for a credential whose signature is verified.
func WithCheckRevocation() CredentialOpt {
	return func(c *credentialOptions) {
		c.isCheckRevocation = true
	}
}

// WithLegacyStatusList lets WithCheckRevocation read status lists in the form
// releases up to v1.15.1 read: an encodedList with no multibase prefix, least
// significant bit first. Without it such a list is refused, because Bitstring
// Status List v1.0 requires the multibase base64url form. The type, the proof, the
// issuer and the validity period of the list are checked either way: one typed
// StatusList2021Credential stays refused, since the first text of StatusList2021
// states no bit order and the later one puts index 0 leftmost, so the list does
// not say how to read it.
//
// Pass it only while the issuer still serves such lists, and only when they count
// from the least significant bit: a list looks the same in either order, and one
// that puts index 0 leftmost, as the first W3C working drafts of Bitstring Status
// List do, is misread, so that a revoked credential can pass.
func WithLegacyStatusList() CredentialOpt {
	return func(c *credentialOptions) {
		c.acceptLegacyStatusList = true
	}
}

// WithKnownContexts approves @context values beyond the contexts the SDK
// bundles, for Verify of a credential whose proof is over its RDF (Data
// Integrity, the legacy hex proofValue). Such a proof does not cover
// @context, so Verify runs the context validation of VC Data Integrity 1.0
// §4.6 before it checks the proof or resolves a DID: every
// member named @context, at the root, in a proof and in @json values such as a
// JSON Schema too, holds only contexts that are bundled or that the loader of
// WithContextLoader answers, or equals one of these values, compared as JSON,
// or Verify refuses the credential with ErrUnknownContext.
// Null and an empty array cannot be approved (ErrEmptyContext). Pass a value
// only if you trust what it defines. It approves a value and supplies no
// content: a URL in it that the SDK does not bundle still needs
// WithContextLoader. Repeated calls add values.
// Do not approve one that gives a name the checks read, such as validUntil or
// digestSRI, an IRI that is not of the W3C: Verify acts on that name only while
// the document spells it so, whatever the proof signs.
// Pass the @context as signed: a proof suite may add its own context when it
// signs, so read it from the signed credential, not from the contents built.
// With WithCheckRevocation the values are approved for the status lists the
// credential names too. Build, sign and attach calls refuse it: §4.6 is a
// verifier's step.
// A proof over the JSON (JOSE, COSE, SD-JWT, JwtProof2020) covers the body's @context,
// so this does not gate such a credential itself; its status lists still use
// these values.
func WithKnownContexts(contexts ...interface{}) CredentialOpt {
	return func(c *credentialOptions) {
		c.knownContexts = append(c.knownContexts, contexts...)
	}
}

// WithAcceptKey makes accept decide, at Verify, over both the revoked and the
// expires of the key that signed, in place of the default, which refuses the key
// from either time on. It is the verifier's own rule, the same function
// didresolver.Config.AcceptKey takes for digitalcredential. To change only what
// revoked does, end with didresolver.DefaultAcceptKey, which still refuses an
// expired key:
//
//	vc.WithAcceptKey(func(k didresolver.KeyInfo) bool {
//		if k.ID == "did:web:issuer.example#key-2024" && k.RevocationReason == "" {
//			k.Revoked = time.Time{} // the issuer told us it retired this key and still holds it
//		}
//		return didresolver.DefaultAcceptKey(k)
//	})
//
// Name the method, not the DID: a document that gives no reason does not tell a
// retired key from a leaked one. accept is given the id of the method, and the
// same public key under another id is asked about on its own, so a rule that is
// to block a key must block every id the document lists it under.
//
// CID 1.0 §2.2 says a method "MUST NOT be used" from its revoked time on, and
// that systems "are expected to not verify any proofs associated with the
// verification method at or after the time of revocation"; that is the default.
// §5.5, in a section that is guidance and not normative, lets verifiers "still
// choose to accept or reject any such proofs or signatures at their own
// discretion"; that is this option. At expires a method "SHOULD cease to be used"
// (§2.2), with the same expectation on systems, and §5.3, guidance too, lets a
// verifier ignore it. An accepted key also verifies what is signed after it was
// revoked or expired: the SDK has no reliable time of signing to compare, and
// proof.created and iat are written by the signer (§5.5.1), so accept is given
// none.
//
// accept is asked once a signature holds, for a key in force too, possibly more
// than once for a key, and from several goroutines when calls that share the
// option run at once. It is asked too about each other entry of the key's id
// that is revoked by now, and about the one in verificationMethod when that is
// expired by now, and must accept them all. It is trusted code: one that returns true for
// everything accepts an expired key and a compromised one. Whatever it says, a
// key must be listed for the proof's purpose in the document of a DID that is
// not deactivated, and a method whose revoked or expires is the zero time is
// refused.
//
// For a key of a token that the issuer's document lists and another defines, accept
// is asked about both: the method there, and the copy the issuer's may hold, under
// the same id. KeyInfo does not say which of the two it is, so a rule by id, as
// above, accepts both: the issuer that revoked its copy is overruled as well. Name
// such an id only when you know of both parties that they still trust the key.
// Neither DID may be deactivated.
//
// The rule holds for every format, and for the status lists WithCheckRevocation
// reads. Of this option and WithAcceptRevokedKeys the later one is used;
// nil changes nothing. Build, sign and attach calls refuse it with
// ErrOptionNotApplicable: it is a verifier's rule and never decides which key
// may sign.
func WithAcceptKey(accept didresolver.AcceptKeyFunc) CredentialOpt {
	return func(c *credentialOptions) { c.keyRule.UseAcceptKey(accept) }
}

// WithAcceptRevokedKeys is the short form of WithAcceptKey for documents
// that give a revocationReason: Verify accepts a signature by a key revoked for
// one of reasons until the key's expires, and for good when it has none. Without
// either option a revoked key verifies nothing, whatever the reason, and Verify
// fails with verificationmethod.ErrKeyRevoked.
//
// revocationReason is a property NDA documents add; W3C CID 1.0 and DID Core
// define none, so a document of another DID method usually needs WithAcceptKey.
// Reasons are compared as written. No reason at all, "" or "keyCompromise" is
// refused with jose.ErrInvalidArgument before a DID of the credential is
// resolved.
//
// As WithAcceptKey says, such a key also verifies what is signed after it was
// revoked. Name only reasons that say the issuer retired the key and still holds
// it, such as the "superseded" a didv2 rotation writes.
//
// It reaches what WithAcceptKey reaches and is refused where that is. Repeated
// calls add reasons.
func WithAcceptRevokedKeys(reasons ...string) CredentialOpt {
	reasons = slices.Clone(reasons)
	return func(c *credentialOptions) { c.keyRule.AddReasons(reasons...) }
}

// WithMaxStatusLists makes WithCheckRevocation refuse a credential whose
// credentialStatus names more than n status lists, before any list is
// fetched; the error wraps ErrTooManyStatusLists. Lists are counted by URL:
// entries on one list share one fetch, whatever statusPurpose each names. A
// refresh or message entry is not counted, since its list is not read.
// Each list costs a fetch of up to 16 MiB and a proof check, so a verifier
// that serves untrusted callers sets the most lists its credentials name.
// n <= 0 leaves the number unbounded, which is the default.
func WithMaxStatusLists(n int) CredentialOpt {
	return func(c *credentialOptions) {
		c.maxStatusLists = n
	}
}

// WithStatusListIssuers makes WithCheckRevocation accept, for a credential
// issued by credentialIssuer, a status list issued by one of listIssuers as
// well as one issued by credentialIssuer itself. Bitstring Status List v1.0
// §2.2 lets the two differ and leaves the trust to the verifier. The trust is
// per credential issuer: a list authority named for one issuer vouches for no
// other issuer's credentials. Without the option only the credential's issuer
// is trusted. An empty credentialIssuer or list issuer is ignored.
func WithStatusListIssuers(credentialIssuer string, listIssuers ...string) CredentialOpt {
	return func(c *credentialOptions) {
		if c.statusListIssuers == nil {
			c.statusListIssuers = map[string][]string{}
		}
		c.statusListIssuers[credentialIssuer] = append(c.statusListIssuers[credentialIssuer], listIssuers...)
	}
}

// WithStatusListHTTPClient sets the HTTP client WithCheckRevocation fetches
// status lists with. Bitstring Status List v1.0 §3.2 says verifiers SHOULD
// cache retrieved lists and SHOULD use proxies; a client with a caching or
// proxying transport does both. It replaces the package default client,
// which refuses non-public addresses; start from
// credentialstatus.NewPublicOnlyHTTPClient and wrap its Transport to keep that
// rule. Set its Timeout: Verify takes no context, so a server that never
// answers holds a client without one. nil keeps the default.
func WithStatusListHTTPClient(client *http.Client) CredentialOpt {
	return func(c *credentialOptions) {
		c.statusListHTTPClient = client
	}
}

// WithSDDisclosures attaches disclosures the caller built itself. It is the
// advanced path: the caller runs sdjwt.BuildDisclosures, puts the processed
// claims — digests and all — into the contents it hands the builder, and passes
// the matching disclosures here.
//
// The builder validates rather than trusts. Every disclosure has to match a
// digest the payload actually carries, and RFC 9901 applies: a disclosure
// matching nothing is refused (§7.1 step 5); so is the same one twice, which
// a Holder may not send (§4) and every reader refuses; and so is a digest
// that appears twice (§4.1, §7.1 step 4).
// A mismatch fails at build time with "invalid SD-JWT disclosures" rather than
// producing a token this SDK's own parser would reject.
//
// Do not combine it with WithSDSelectivePaths for the same claim. Those paths
// make the builder generate its own digests with a fresh salt, which no
// previously built disclosure can match. Combined for other claims, the
// digests already in the contents are kept: build the digests and the
// disclosures with one hash, and pass WithSDHashAlgorithm with the value given
// to BuildDisclosuresInput.HashAlgorithm, or the build is refused.
//
// The builder holds the credential to its data model twice, with these claims
// concealed and with them disclosed, since Verify may meet either. It refuses
// one that does not conform both ways (ErrNonConformingDocument).
//
// For the ordinary case, name the claims with WithSDSelectivePaths and let the
// builder do both halves. To re-assemble a stored credential, parse the token:
// ParseJOSECredential reads the disclosures from the string. To reveal a subset
// of a credential already issued, use JOSECredential.Present.
//
// Applies to NewJOSECredential only. NewJWTCredential and the JSON-LD calls
// refuse it with ErrSDJWTRequiresJOSE, the other VC-JOSE-COSE calls with
// ErrOptionNotApplicable.
func WithSDDisclosures(disclosures []string) CredentialOpt {
	return func(c *credentialOptions) {
		c.sdDisclosures = disclosures
	}
}

// WithSDSelectivePaths declares which claims should be selectively disclosable.
// When provided, the SDK will use sdjwt.BuildDisclosures to construct SD-JWT structures
// during credential issuance.
//
// A path to, or inside, a property a verifier decides on is refused (vc-jose-
// cose (W3C REC 2026-10-13) §3.2.1, RFC 9901 §9.7), and so is a top-level
// path; see WithSDDecoyDigests for the list and the reason.
//
// Applies to NewJOSECredential only. NewJWTCredential and the JSON-LD calls
// refuse it with ErrSDJWTRequiresJOSE, the other VC-JOSE-COSE calls with
// ErrOptionNotApplicable.
func WithSDSelectivePaths(paths []string) CredentialOpt {
	return func(c *credentialOptions) {
		c.sdSelectivePaths = paths
	}
}

// WithSDHashAlgorithm sets the hash algorithm for SD-JWT.
// Supported: sha-256, sha-384, sha-512. Empty string defaults to sha-256.
// It needs WithSDSelectivePaths, WithSDDecoyDigests, WithSDDisclosures or
// WithConfirmationKey, which make the credential a vc+sd-jwt; on its own it
// is refused with ErrOptionNotApplicable.
//
// Applies to NewJOSECredential only. NewJWTCredential and the JSON-LD calls
// refuse it with ErrSDJWTRequiresJOSE, the other VC-JOSE-COSE calls with
// ErrOptionNotApplicable.
func WithSDHashAlgorithm(alg string) CredentialOpt {
	return func(c *credentialOptions) {
		c.sdAlg = alg
	}
}

// WithSDShuffle has no effect: every _sd array is sorted, which hides the
// order of the claims (RFC 9901 §4.2.4.1), and array decoys go at random
// positions.
//
// Deprecated: drop the option; it will be removed in a future release.
//
// Applies to NewJOSECredential only. NewJWTCredential and the JSON-LD calls
// refuse it with ErrSDJWTRequiresJOSE, the other VC-JOSE-COSE calls with
// ErrOptionNotApplicable.
func WithSDShuffle(enabled bool) CredentialOpt {
	return func(c *credentialOptions) {
		c.sdShuffle = enabled
	}
}

// WithSDDecoyDigests adds decoy digests at specified parent paths to obscure the
// number of disclosed claims. Each Decoy specifies the path where decoy digests
// should be added and the count of decoys.
//
// The path names an object (decoys go into its _sd) or an array (decoys become
// placeholders at random positions); a path to an array element adds to that
// array, a path to any other value adds to the object holding it, and a path
// not in the credential is refused.
//
// The path must not be in, or be, one of the properties a verifier decides on
// (@context, type, issuer, the validity window, credentialStatus,
// credentialSchema, relatedResource, iss, exp, nbf, cnf, aud as a whole), and
// must not be the root: a root digest with no disclosure cannot be told from a
// withheld exp or nbf, which this builder does not write, so the credential
// would fail Verify (RFC 9901 §9.7).
//
// Example: WithSDDecoyDigests([]vc.Decoy{{Path: "credentialSubject", Count: 3}})
//
// Applies to NewJOSECredential only. NewJWTCredential and the JSON-LD calls
// refuse it with ErrSDJWTRequiresJOSE, the other VC-JOSE-COSE calls with
// ErrOptionNotApplicable.
func WithSDDecoyDigests(decoys []Decoy) CredentialOpt {
	return func(c *credentialOptions) {
		c.sdDecoys = decoys
	}
}

// WithSchemaLoader sets where WithSchemaValidation gets schemas from. The loader
// is asked for each credentialSchema id, as the credential writes it, and for
// every URL the schemas name in $ref and $schema, once per credential for each
// id or URL. The drafts published at json-schema.org are built in, and asked
// for only when an id names one; the credential is then held to the built-in
// copy, whatever the loader returned. Return the same document for every
// fragment of a URL: the first one returned is used for all of them.
//
// Whoever wrote the credential chose the id, its fragment included, which
// selects a subschema (an array index in it is written as in RFC 6901 §4: "0",
// not "00"), and the SDK does not limit how long a schema takes to evaluate: one
// of a few hundred bytes can take longer than you will wait. So
// return only schemas you trust, compare the id whole, and return an error for
// any other. Trust none that refers to itself more than once for the same
// member, as from two branches of anyOf, from if and then, from properties and
// patternProperties, or by a $ref beside them: time and memory then at least
// double with each level the sender nests, up to 64. Limit the size of the
// credential too: under uniqueItems the sender can make an array cost the square
// of its length.
//
// At Verify the bytes are held to the digest the credential's relatedResource
// states for that URL (ErrRelatedResourceMismatch).
func WithSchemaLoader(loader SchemaLoaderFunc) CredentialOpt {
	return func(c *credentialOptions) {
		if loader == nil {
			return
		}
		c.loadedSchemaLoader = loader
	}
}

// WithResolver sets the resolver DIDs are read with: the issuer's, those of other
// parties whose keys its document lists, the one whose key a proof on a JSON credential
// names and, under WithCheckRevocation, the same for the status lists. Of this option
// and WithBaseURL the later one is used. A nil interface changes nothing.
func WithResolver(resolver verificationmethod.ResolverProvider) CredentialOpt {
	return func(c *credentialOptions) {
		c.didSource.UseResolver(resolver)
	}
}

// ErrKeyBinding is wrapped by the error Verify returns when the credential's
// key binding is refused: a vc+sd-jwt with cnf came and neither WithKBJWT nor
// WithKBJWTNotRequired was given, or WithKBJWT was given and the KB-JWT is
// missing or does not verify (RFC 9901 §7.3 steps 2 and 5).
var ErrKeyBinding = kbjwt.ErrKeyBinding

// WithKBJWT (verifying) requires a Key Binding JWT (RFC 9901 §7.3) on a
// vc+sd-jwt credential. The audience is this verifier's identifier, the nonce
// was given to the holder for this transaction. Pass it to Verify, or to
// ParseJOSECredential with the token. A missing KB-JWT or one that does not
// verify is refused with an error wrapping ErrKeyBinding.
//
// Whether Key Binding is required is the verifier's decision, made before it
// verifies and never by what the presenter sent (§9.5). A vc+sd-jwt whose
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
// VCDM 1.1 JWT credential refuses it with ErrOptionNotApplicable. A vc+jwt
// carries no KB-JWT, so verifying one with it fails with ErrKeyBinding.
func WithKBJWT(audience, nonce string) CredentialOpt {
	return func(c *credentialOptions) {
		c.kb.Required = true
		c.kb.Audience = audience
		c.kb.Nonce = nonce
		c.isVerifyProof = true
	}
}

// WithKBJWTNotRequired (verifying) accepts a vc+sd-jwt that is bound to a
// holder key without proof that its presenter holds that key; a KB-JWT it
// carries is not checked. Anyone who got a copy of the credential passes then
// (RFC 9901 §9.5), so it is for a caller that is not being presented to, such
// as a holder checking what it received, or that learns who presents in another
// way. It concerns cnf alone and turns no other check off. Verify and the Parse
// functions accept it on every format, so one option list can serve
// credentials of several; WithKBJWT beside it, a constructor or a signing call
// is refused with ErrOptionNotApplicable.
func WithKBJWTNotRequired() CredentialOpt {
	return func(c *credentialOptions) {
		c.kb.NotRequired = true
	}
}

// ErrSignerNotIssuer is wrapped by the error Verify returns when a JSON
// credential has no proof made by its issuer; see WithIssuerMatchNotRequired.
var ErrSignerNotIssuer = errors.New("the credential is not signed by its issuer")

// WithIssuerMatchNotRequired (verifying) accepts a JSON credential whose proofs
// are all by DIDs other than its issuer. Without it Verify compares the DID of
// each proof's verificationMethod with issuer and refuses with
// ErrSignerNotIssuer unless one is the same, letter for letter; the proofs of
// other DIDs beside it must verify as well (VC Data Integrity 1.0 §2.6,
// §2.1.1). With WithProofVerificationMethod the selected proof is the one
// compared.
//
// With this option anyone with a DID can sign a credential that names any
// issuer, so after Verify decide whether the signer may sign for that issuer.
// On a JSON credential the signer is the DID before the "#" in
// proof.verificationMethod, read by that exact name from GetContents. proof is one
// object or an array. Verify checked every proof in it, so each has a signer,
// unless WithProofVerificationMethod selected one: then only that one was
// checked, and any other may be forged. A JwtProof2020 proof is always by the
// issuer, and its verificationMethod may be absent or name no DID ("#key-1"). In
// a token or COSE credential a proof member is data nobody checked, and the
// signer is the issuer; a VC 1.1 JWT may name it only in the iss of its payload,
// which GetContents does not return.
//
// The option is for a verifier that knows such a signer, as when one
// organization signs for another, and for a credential whose issuer is not a
// DID, such as an https URL (VC Data Model 2.0 §4.7): no signer matches one.
//
// An issuer can also let a partner sign without any verifier passing this
// option: it lists the partner's public key in its own DID document, as a
// method under its own DID with itself as controller, and that method under
// assertionMethod (Controlled Identifiers 1.0 §2.1.2, §3.3), and the partner
// signs with the URL of that method. On a JSON credential Verify does not follow a
// reference from the issuer's document to a method of the partner's DID; the proof
// is then by the partner's DID. On a JWT, vc+sd-jwt or COSE credential it does:
// listing the partner's key lets the partner sign as the issuer.
//
// It changes nothing on a JWT, vc+sd-jwt or COSE credential or a JwtProof2020
// proof: the issuer's own document must list their key, and for JwtProof2020
// define it too. Verify and
// the Parse functions accept it on every format; a constructor or a signing
// call refuses it with ErrOptionNotApplicable. For the credentials in a
// presentation, pass it in vp.WithVCValidation.
func WithIssuerMatchNotRequired() CredentialOpt {
	return func(c *credentialOptions) {
		c.issuerMatchWaived = true
	}
}

// WithKBJWTMaxAge sets the maximum age of the iat claim in the KB-JWT. The
// default is 5 minutes, and the clock skew comes on top (WithKBJWTClockSkew).
// One KB-JWT passes from the skew before its iat to the age plus the skew after
// it, so remember a used nonce for the age plus twice the skew, 7 minutes by
// default. A negative age is refused. It goes with WithKBJWT:
// a non-zero age without it is refused with ErrOptionNotApplicable, and zero
// means the default.
func WithKBJWTMaxAge(d time.Duration) CredentialOpt {
	return func(c *credentialOptions) {
		c.kb.MaxAge = d
	}
}

// WithKBJWTClockSkew sets the clock skew tolerance for KB-JWT time checks (iat,
// exp, nbf). Not passed, it is 1 minute; zero allows no skew, and a negative
// skew is refused. It goes with WithKBJWT: a non-zero skew without it is
// refused with ErrOptionNotApplicable. WithLeeway does not change it.
func WithKBJWTClockSkew(d time.Duration) CredentialOpt {
	return func(c *credentialOptions) {
		c.kb.ClockSkew = &d
	}
}

// WithConfirmationKey (issuing) puts the holder's public key in the cnf.jwk
// claim (RFC 9901 §4.1.2, RFC 7800 §3.2), binding the SD-JWT credential to
// the holder so a verifier can require a Key Binding JWT signed by this key.
// Only ECDSA P-256 and secp256k1 keys are supported. The credential is issued
// as vc+sd-jwt even with nothing disclosable, since a KB-JWT rides only on an
// SD-JWT. Signing, verifying and other formats refuse the option with
// ErrOptionNotApplicable.
func WithConfirmationKey(pub crypto.PublicKey) CredentialOpt {
	return func(c *credentialOptions) {
		c.confirmationKey = pub
		c.bindHolder = true
	}
}

// WithJSONLDLimits bounds the JSON-LD work verifying a document can cause
// (processor.JSONLDLimits). MaxValues and MaxPathBytes are checked on the JSON
// before any JSON-LD processing; MaxScopedContextUses is enforced by json-gold
// in the proof's canonicalization, the compacted-form check, the expansion that
// checks the document conforms to VC Data Model 2.0 and, on a vc+jwt, the pass
// over its contexts that tells its claims from its terms. Each step counts
// from zero. A document over a limit
// is refused with processor.ErrTooManyValues, processor.ErrPathsTooLong or
// processor.ErrTooManyScopedContextUses, never as non-conforming.
//
// Each status list WithCheckRevocation fetches is held to the same limits,
// counted on its own.
//
// The proof of a JSON-LD credential is over a form that Verify has to build
// before it knows whether the signature holds. A verifier of documents from
// unknown senders bounds the size of the request first, then sets every field:
//
//	err := cred.Verify(vc.WithResolver(resolver), vc.WithJSONLDLimits(processor.JSONLDLimits{
//		MaxValues:            2000,    // JSON values: object members and array elements
//		MaxPathBytes:         500_000, // the names and ids on the way to each value, and a byte for it, all together
//		MaxScopedContextUses: 200,     // uses of a term's own context
//	}))
//
// No limit is set by default, because only the application knows its largest
// credential: a limit below that refuses it. Take the numbers from that
// credential, with headroom. The paths of the credentials in this repository's
// test data take up to about three times the size of the document, and those of
// a presentation of ten credentials two to six times;
// processor.CheckJSONLDLimits tries a limit on a document. An enveloped
// credential carries its whole token in its id, so its paths take about five
// times the token as this SDK writes it, and about three times when its
// @context and type are strings. The godoc of processor.JSONLDLimits says what
// each field counts.
//
// For a token, or a document with JwtProof2020 proofs only, the limits alone do
// not bound the work: check its contexts before Verify as well. Parse it
// without Verify, pass every member named @context in what GetContents returns
// to processor.ValidateContext, whose godoc says how, and refuse the document
// on an error. A presentation, however it is secured, can carry a credential as
// a token: before you verify the presentation, read each entry of
// verifiableCredential with ParseCredential and check its contexts the same
// way.
//
// On a JSON-LD credential MaxValues and MaxPathBytes are checked before a DID
// is resolved, and the paths once more after it when your loader returns a
// context with another name for @id or @nest. WithMaxProofs limits what a
// document with many proofs costs. Hash takes no limits: call it after Verify;
// for a credential with JwtProof2020 proofs only, check its contexts first, as
// the godoc of Hash says.
//
// Applies to Verify and to Parse with WithVerifyProof; signing calls ignore it.
func WithJSONLDLimits(limits processor.JSONLDLimits) CredentialOpt {
	return func(c *credentialOptions) {
		c.jsonldLimits = limits
	}
}

// signingOptions returns opts for a signing call, minus proof verification:
// there is no signature to verify before signing, and the signing paths check
// the fresh signature against the verification method's key. The other
// checks (schema, expiration) read the content, so they run before the signer
// is called. The three-index slice makes append allocate,
// so the caller's slice is never written to.
func signingOptions(opts []CredentialOpt) []CredentialOpt {
	return append(opts[:len(opts):len(opts)], func(c *credentialOptions) { c.isVerifyProof = false })
}

// getOptions returns the credential options.
func getOptions(opts ...CredentialOpt) *credentialOptions {
	options := &credentialOptions{
		isValidateSchema:   false,
		isVerifyProof:      false,
		isCheckExpiration:  false,
		isCheckRevocation:  false,
		loadedSchemaLoader: nil,
	}

	for _, opt := range opts {
		opt(options)
	}

	options.resolver = options.didSource.Resolver(config.BaseURL)
	// After every option: the caller's vc.WithResolver is wrapped too.
	if options.didTable != nil {
		options.resolver = options.didTable.Wrap(options.resolver)
	}

	return options
}

// ParseCredential parses a credential from various formats into a Credential.
func ParseCredential(rawCredential []byte, opts ...CredentialOpt) (Credential, error) {
	c, err := parseCredential(rawCredential, opts...)
	if err != nil {
		// The parsers return concrete pointer types; a nil one must not reach
		// the caller as a non-nil Credential.
		return nil, err
	}
	return c, nil
}

func parseCredential(rawCredential []byte, opts ...CredentialOpt) (Credential, error) {
	if len(rawCredential) == 0 {
		return nil, fmt.Errorf("JSON string is empty: %w", jose.ErrMalformed)
	}

	// COSE_Sign1 input is routed by its tag-18 head; the COSE parser judges the rest.
	if coseinternal.IsCOSESign1(rawCredential) {
		return ParseCOSECredential(rawCredential, opts...)
	}

	if isJSONCredential(rawCredential) {
		// Check for EnvelopedVerifiableCredential data URI per W3C VC 2.0 / vc-jose-cose.
		//
		// VCDM 2.0 §4.13 pairs the data: URI with the EnvelopedVerifiableCredential
		// type, and both halves are load-bearing: unwrapping on the id alone lets
		// any JSON borrow an id and be read as whatever that id points at, with its
		// own type, issuer and subject silently discarded.
		peek, err := vcdm.DecodeDocument(rawCredential)
		if err != nil {
			return nil, fmt.Errorf("failed to unmarshal credential: %w", err)
		}
		if vcdm.IsEnvelope(peek) {
			mediaType, token, err := vcdm.OpenEnvelope(peek)
			if err != nil {
				return nil, err
			}
			// Parse the token as vc-jose-cose rather than recursing through
			// ParseCredential: the envelope is defined to hold a vc+jwt,
			// vc+sd-jwt or vc+cose, so this refuses a VC 1.1 JWT hidden
			// inside a v2 envelope, and keeps the nesting to one level.
			if mediaType == vcdm.MediaTypeVCCOSE {
				coseBytes, err := vcdm.DecodeCOSEToken(token)
				if err != nil {
					return nil, err
				}
				return ParseCOSECredential(coseBytes, opts...)
			}
			return ParseJOSECredential(token, opts...)
		}
		return ParseJSONCredential(rawCredential, opts...)
	}

	valStr := strings.TrimSpace(strings.Trim(string(rawCredential), "\""))
	if sdjwt.IsSDJWT(valStr) || isJWTCredential(valStr) {
		// Auto-detect vc-jose-cose (vc+jwt) vs legacy VC 1.1 JWT
		// Only the issuer-signed JWT's header routes, so nothing after the
		// first "~" is decoded here; the parser it routes to bounds the rest.
		baseJWT, _, _ := strings.Cut(valStr, "~")
		parts := strings.Split(baseJWT, ".")
		if len(parts) >= 2 {
			// The header decides the parser, so it is read by the rules every
			// parser reads it with: a duplicate typ must not route one way
			// and verify another.
			header, err := jwtutil.DecodeHeaderSegment(parts[0])
			if err != nil {
				return nil, fmt.Errorf("failed to parse credential: invalid JWT header: %w", err)
			}
			if typ, ok := header["typ"].(string); ok {
				// Both vc+jwt and vc+sd-jwt are vc-jose-cose; only the
				// securing mechanism differs, so both route here. A tilde
				// alone does not decide it: a VC 1.1 SD-JWT has the same
				// shape with typ "JWT" and its claims under vc. It goes to the
				// 1.1 path below, which refuses it with ErrSDJWTRequiresJOSE.
				// SD-JWT profiles other than vc+sd-jwt, such as the IETF SD-JWT
				// VC (dc+sd-jwt), are not read here; name the typ rather than
				// point at JOSE.
				if strings.HasSuffix(strings.ToLower(typ), "+sd-jwt") && !isJOSECredentialTyp(typ) {
					return nil, fmt.Errorf("failed to parse credential: unsupported SD-JWT typ %.64q: only vc+sd-jwt is read", typ)
				}
				if isJOSECredentialTyp(typ) {
					return ParseJOSECredential(valStr, opts...)
				}
			}
		}
		return ParseJWTCredential(valStr, opts...)
	}

	return nil, fmt.Errorf("failed to parse credential: not a valid JSON, SD-JWT, JWT, or COSE credential: %w", jose.ErrMalformed)
}

// ParseCredentialWithValidation parses a credential from various formats into a Credential with validation.
// It adds opts to WithSchemaValidation and WithVerifyProof. A credential that
// names a schema needs WithSchemaLoader, one secured as a JWT or CWT that
// carries aud needs WithExpectedAudience, and a vc+sd-jwt with cnf needs
// WithKBJWT or WithKBJWTNotRequired.
func ParseCredentialWithValidation(rawCredential []byte, opts ...CredentialOpt) (Credential, error) {
	return ParseCredential(rawCredential, append([]CredentialOpt{WithSchemaValidation(), WithVerifyProof()}, opts...)...)
}

func isJSONCredential(rawCredential []byte) bool {
	if len(rawCredential) == 0 {
		return false
	}

	if !json.Valid(rawCredential) {
		return false
	}

	var jsonMap map[string]interface{}
	err := json.Unmarshal(rawCredential, &jsonMap)
	if err != nil {
		return false
	}

	return true
}

func isJWTCredential(valStr string) bool {
	valStr = strings.Trim(valStr, "\"")
	regex := `^[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+$`
	match, _ := regexp.MatchString(regex, valStr)
	return match
}
