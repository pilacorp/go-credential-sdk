package vc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/compactform"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jsonldform"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

type JSONCredential struct {
	credentialData CredentialData
}

var _ Credential = (*JSONCredential)(nil)

// NewJSONCredential builds a VC Data Model 2.0 credential, so its @context must
// start with the v2 context (§4.3). To sign a VC 1.1 document, give
// ParseJSONCredential the JSON with its issuanceDate, which CredentialContents
// does not hold.
//
// A term no context defines is refused when the credential is signed, not here,
// unless the @context names undefined-terms/v2 elsewhere than last: such a
// credential is expanded here, which fetches any context the SDK does not
// bundle.
func NewJSONCredential(vcc CredentialContents, opts ...CredentialOpt) (*JSONCredential, error) {
	if _, err := checkOptions(opts, optrules.Build, optrules.JSONLD); err != nil {
		return nil, err
	}
	m, err := serializeCredentialContents(&vcc)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize credential contents: %w", err)
	}
	if err := requireV2Context(m["@context"]); err != nil {
		return nil, err
	}
	if err := requireConformingToBuild(m); err != nil {
		return nil, err
	}

	e := &JSONCredential{
		credentialData: m,
	}
	return e, e.executeOptions(opts...)
}

func ParseJSONCredential(rawJSON []byte, opts ...CredentialOpt) (*JSONCredential, error) {
	options, err := checkOptions(opts, optrules.Verify, optrules.JSONLD)
	if err != nil {
		return nil, err
	}
	if !isJSONCredential(rawJSON) {
		return nil, fmt.Errorf("invalid JSON format")
	}

	if len(rawJSON) == 0 {
		return nil, fmt.Errorf("JSON string is empty")
	}

	var m CredentialData
	if err := json.Unmarshal(rawJSON, &m); err != nil {
		return nil, fmt.Errorf("failed to unmarshal credential: %w", err)
	}
	// executeOptions checks this again for Verify; here a document that is no
	// credential gets no credential back.
	if err := requireParsedCredentialProperties(m, liftsLegacyHex(options, m)); err != nil {
		return nil, err
	}
	e := &JSONCredential{credentialData: m}

	return e, e.executeOptions(opts...)
}

// Required on every credential by VC Data Model 2.0 §4.3, §4.5, §4.7, §4.8.
var requiredCredentialProperties = []string{"@context", "type", "issuer", "credentialSubject"}

// requireCredentialProperties holds a credential of either data model version
// to what both require: those properties present, and a type naming a
// credential. The v2 @context URL is not among them: it would reject the
// VC 1.1 documents this SDK still signs when parsed.
func requireCredentialProperties(m CredentialData) error {
	for _, p := range requiredCredentialProperties {
		if isEmptyValue(m[p]) {
			return fmt.Errorf("credential is missing %s: %w", p, ErrNonConformingDocument)
		}
	}
	return vcdm.RequireCredentialType(m["type"])
}

// requireParsedCredentialProperties is requireCredentialProperties for a
// credential that already exists. For a legacy hex credential under
// WithLegacyDocuments (legacyHex) a type without VerifiableCredential passes,
// as it did on v1.14.0 and earlier, which issued such credentials; a type that
// names a presentation is still refused, so a signed presentation is never
// read as a credential.
func requireParsedCredentialProperties(m CredentialData, legacyHex bool) error {
	if !legacyHex {
		return requireCredentialProperties(m)
	}
	for _, p := range requiredCredentialProperties {
		if isEmptyValue(m[p]) {
			return fmt.Errorf("credential is missing %s: %w", p, ErrNonConformingDocument)
		}
	}
	return requireLegacyCredentialType(m["type"])
}

// requireLegacyCredentialType is the type check WithLegacyDocuments leaves on a
// credential an older release issued: a type without VerifiableCredential,
// or none, passes, as releases up to v1.15.1 let it, but one that names a
// presentation is refused, so a signed presentation is never read as a
// credential. A JSON-LD caller checks for a missing type before this.
func requireLegacyCredentialType(typ interface{}) error {
	_, isPresentation, err := vcdm.TypeKind(typ)
	if err != nil {
		return err
	}
	if isPresentation {
		return fmt.Errorf("credential type names a presentation: %w", ErrNonConformingDocument)
	}
	return nil
}

// liftsLegacyHex reports whether WithLegacyDocuments lifts what v1.14.0 did
// not check for m: only when every proof is a legacy hex one, so a holder
// cannot strip the issuer's multibase proof of its checks by adding one.
func liftsLegacyHex(o *credentialOptions, m CredentialData) bool {
	return o.legacyDocuments && (*jsonmap.JSONMap)(&m).OnlyLegacyHexProofs()
}

// credentialsV2Context is the @context VC Data Model 2.0 §4.3 requires first on
// every credential. vc-jose-cose is defined against 2.0 only, so the JOSE paths
// hold documents to it, and so does NewJSONCredential; the VC 1.1 paths do not,
// and keep their own context.
const credentialsV2Context = vcdm.ContextV2

// requireJOSECredential checks a payload really is the VC 2.0 credential its
// vc+jwt media type claims: the properties every credential carries, the v2
// @context, and a type that names a credential rather than something else.
//
// Per vc-jose-cose § Validation the verified payload must be a well-formed
// credential; verifying the signature alone does not establish that.
func requireJOSECredential(m CredentialData) error {
	if err := requireCredentialProperties(m); err != nil {
		return err
	}
	return requireV2Context(m["@context"])
}

// requireV2Context enforces VCDM 2.0 §4.3: the v2 URL comes first. The data
// model asks for an ordered set, but a lone string means the same thing and is
// accepted rather than turned into a second way to fail.
func requireV2Context(v interface{}) error {
	if !vcdm.StartsWithV2(v) {
		return fmt.Errorf("credential must name %q first in @context (VC Data Model 2.0 §4.3), got %.64q: %w", credentialsV2Context, vcdm.FirstContext(v), ErrNonConformingDocument)
	}
	return nil
}

// requireConformingToSign is requireConformingJSONLD for a document about to
// be signed, or to have a proof attached: the caller's own, so no verifier
// limit applies. Every route that calls it checks the compacted form itself,
// after its options.
func requireConformingToSign(m CredentialData) error {
	return requireConformingJSONLD(m, vcdm.Options{Sign: true}, jsonldform.Covered{CompactedForm: true}, processor.JSONLDLimits{})
}

// requireConformingToBuild holds a credential being built to the rules read by
// member name. What needs JSON-LD processing (the terms, the compacted form)
// waits for requireConformingToSign, so a build fetches no context.
func requireConformingToBuild(m CredentialData) error {
	doc, err := wireForm(m)
	if err != nil {
		return err
	}
	return vcdm.CheckCredential(doc, vcdm.Options{Sign: true})
}

// hasType reports whether a type property names want. Shared with the vp package
// through internal/vcdm, because both decide the same thing about the same data
// model and two copies of that rule would drift.
func hasType(v interface{}, want string) bool {
	return vcdm.HasType(v, want)
}

// isEmptyValue treats absent, null, "" and empty arrays/objects alike.
func isEmptyValue(v interface{}) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case []interface{}:
		return len(t) == 0
	case map[string]interface{}:
		return len(t) == 0
	}
	return false
}

// AddProof signs with a raw P-256 private key (hex scalar).
//
// Deprecated: prefer AddProofByProvider, which keeps the key outside the SDK.
func (e *JSONCredential) AddProof(priv string, opts ...CredentialOpt) error {
	p256Signer, err := signer.NewP256ProviderFromHex(priv)
	if err != nil {
		return fmt.Errorf("failed to create P-256 signer: %w", err)
	}
	return e.AddProofByProvider(p256Signer, opts...)
}

// AddProofByProvider signs with a provider, bound to the VM
// WithVerificationMethodKey pins, or by default the issuer's only VM / latest
// active assertionMethod VM (verificationmethod.SelectDefaultSigningVM).
//
// The proof suite follows the verification method's key: a P-256 key produces
// an ecdsa-rdfc-2019 proof, a secp256k1 key an EcdsaSecp256k1Signature2019 one.
// The second suite needs its terms defined, so its @context is added to the
// document unless the document already defines them. RSA is rejected either
// way.
//
// A resolver is REQUIRED at signing time: the SDK reads the VM's key type from
// the resolved DID document. Provide one with WithResolver (a default HTTP
// resolver is used otherwise).
func (e *JSONCredential) AddProofByProvider(provider signer.SignerProvider, opts ...CredentialOpt) error {
	if provider == nil {
		return fmt.Errorf("signer provider cannot be nil")
	}
	if _, err := checkOptions(opts, optrules.Sign, optrules.JSONLD); err != nil {
		return err
	}

	// Before the options, which may go to the network for a schema.
	if err := requireConformingToSign(e.credentialData); err != nil {
		return fmt.Errorf("cannot sign: %w", err)
	}
	if err := e.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}
	// Verify refuses a credential whose JSON is not in compacted form, so the
	// SDK does not sign one.
	if err := e.verifyCompactedForm(processor.JSONLDLimits{}); err != nil {
		return fmt.Errorf("cannot sign: %w", err)
	}

	vm, vmURL, err := e.resolveSigningVMEntry(opts...)
	if err != nil {
		return err
	}

	kind, ok := verificationmethod.VMKeyKind(vm)
	if !ok {
		return fmt.Errorf("verification method %q has an unrecognized key type", errtext.Clip(vmURL))
	}

	suite, err := jsonmap.SigningSuiteForKey(kind)
	if err != nil {
		return err
	}

	vmPub, err := verificationmethod.ECPubFromVM(vm)
	if err != nil {
		return fmt.Errorf("verification method %q: %w", errtext.Clip(vmURL), err)
	}

	m := (*jsonmap.JSONMap)(&e.credentialData)

	if suite == jsonmap.EcdsaSecp256k1Signature2019 {
		return m.AddEcdsaSecp256k1Proof(
			provider, vmURL, "assertionMethod", jsonmap.WithVMPublicKey(vmPub))
	}
	return m.AddECDSAProof(
		provider, vmURL, "assertionMethod", jsonmap.WithVMPublicKey(vmPub))
}

// resolveSigningVMEntry resolves the verification method to sign with and
// returns the entry so the caller can read its key type and choose the
// cryptosuite. Shared with ECDSASDCredential.
func (e *JSONCredential) resolveSigningVMEntry(opts ...CredentialOpt) (*verificationmethod.VerificationMethodEntry, string, error) {
	issuer, ok := jsonmap.DIDFromField(e.credentialData["issuer"])
	if !ok {
		return nil, "", fmt.Errorf("issuer is missing or invalid")
	}

	options := getOptions(opts...)

	return verificationmethod.ResolveSigningVM(context.Background(), issuer, "assertionMethod", options.verificationMethodKey, options.resolver)
}

// GetSigningInput returns the SHA-256 digest of the canonicalized document
// body. For an ecdsa-rdfc-2019 proof, pass it to CreateProofSigning to obtain
// the digest the external signer signs.
//
// It does not hold the credential to its data model; AddCustomProof does, after
// the external signer has signed. A credential NewJSONCredential built conforms
// already, less its compacted form; one that was parsed may not.
func (e *JSONCredential) GetSigningInput() ([]byte, error) {
	return (*jsonmap.JSONMap)(&e.credentialData).DocumentDigest()
}

// CreateProofSigning returns the 32-byte digest the external signer signs:
// SHA-256 of the section 3.2.4 hashData built from docHash and the proof options.
func (e *JSONCredential) CreateProofSigning(docHash []byte, proof *dto.Proof) ([]byte, error) {
	hashData, err := (*jsonmap.JSONMap)(&e.credentialData).ProofHashData(docHash, proof)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(hashData)
	return digest[:], nil
}

// AddCustomProof attaches a proof signed outside the SDK, the last step of
// GetSigningInput → CreateProofSigning → sign → AddCustomProof.
//
// The proof is attached as given, apart from two things: this release issues
// base58btc ("z") ecdsa-rdfc-2019 values only, and the legacy hex form is
// refused; and a high-S ECDSA signature is attached as its low-S twin (s
// replaced by n-s), since both verify and one form keeps one Hash().
//
// Pass WithVerifyProof to have the proof checked before it is attached: the DID
// in proof.verificationMethod is resolved and the signature checked against
// that key, so a proof signed over the wrong digest or by the wrong key fails
// here rather than at whoever receives the credential. A proof at or past its
// expires is refused with jwt.ErrExpired, as Verify refuses it. It costs one DID
// resolution; without the option the proof is not checked, as before. The
// credential is held to its data model either way (ErrNonConformingDocument).
// Only ecdsa-rdfc-2019 can be checked this way — see
// jsonmap.JSONMap.VerifyDetachedProof.
//
// A failed check leaves the credential exactly as it was.
func (e *JSONCredential) AddCustomProof(proof *dto.Proof, opts ...CredentialOpt) error {
	if proof == nil {
		return fmt.Errorf("proof cannot be nil")
	}
	options, err := checkOptions(opts, optrules.Attach, optrules.JSONLD)
	if err != nil {
		return err
	}

	if proof.Type == jsonmap.DataIntegrityProof && proof.Cryptosuite == jsonmap.ECDSARDFC2019 &&
		!strings.HasPrefix(proof.ProofValue, jsonmap.MultibaseBase58BTCPrefix) {
		return fmt.Errorf("proofValue must be multibase base58btc (%q prefix); hex proofs are no longer issued", jsonmap.MultibaseBase58BTCPrefix)
	}
	if err := requireConformingToSign(e.credentialData); err != nil {
		return fmt.Errorf("cannot attach proof: %w", err)
	}
	m := (*jsonmap.JSONMap)(&e.credentialData)

	// Before the content options, because this is the question the caller just
	// asked by handing over a proof, and before attaching, so a proof that does
	// not check out leaves nothing behind.
	if options.isVerifyProof {
		if err := m.VerifyDetachedProof(options.resolver, proof, jsonmap.WithExpectedProofPurpose(options.diProofPurpose())); err != nil {
			return err
		}
		if err := diproof.CheckExpires([]dto.Proof{*proof}, options.leeway); err != nil {
			return err
		}
	}

	if err := e.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}
	if err := e.verifyCompactedForm(processor.JSONLDLimits{}); err != nil {
		return fmt.Errorf("cannot attach proof: %w", err)
	}

	return m.AddCustomProof(proof)
}

func (e *JSONCredential) Verify(opts ...CredentialOpt) error {
	if _, err := checkOptions(opts, optrules.Verify, optrules.JSONLD); err != nil {
		return err
	}
	// The caller owns opts: append to a copy, never into its spare capacity.
	opts = append(opts[:len(opts):len(opts)], WithVerifyProof())

	return e.executeOptions(opts...)
}

func (e *JSONCredential) Serialize() (any, error) {
	// Check if credential has proof
	if e.credentialData["proof"] == nil {
		return nil, fmt.Errorf("credential must have proof before serialization")
	}

	return (*jsonmap.JSONMap)(&e.credentialData).ToMap()
}

// Hash returns the SHA-256 hash (hex-encoded) of the JSON-LD canonicalized (URDNA2015)
// full credential, including the proof field — the identity of a signed
// credential (Merkle leaf). A multibase proof ("z" / "u", Data Integrity) is
// hashed with processor.Canonicalize; any other proof keeps CanonicalizeFull,
// so its digest changes only for the cases README lists under "Upgrading from
// piprate/json-gold"; LegacyHash returns the earlier digest. Only the first
// proof decides.
func (e *JSONCredential) Hash() (string, error) {
	if e.credentialData["proof"] == nil {
		return "", fmt.Errorf("credential must have proof before hashing")
	}
	m := (*jsonmap.JSONMap)(&e.credentialData)

	var digest []byte
	if m.HasMultibaseProof() {
		full, err := m.ToMap()
		if err != nil {
			return "", err
		}
		canonical, err := processor.Canonicalize(full)
		if err != nil {
			return "", fmt.Errorf("failed to canonicalize credential: %w", err)
		}
		sum := sha256.Sum256(canonical)
		digest = sum[:]
	} else {
		var err error
		if digest, err = m.CanonicalizeFull(); err != nil {
			return "", fmt.Errorf("failed to canonicalize credential: %w", err)
		}
	}

	return hex.EncodeToString(digest), nil
}

func (e *JSONCredential) GetContents() ([]byte, error) {
	return (*jsonmap.JSONMap)(&e.credentialData).ToJSON()
}

func (e *JSONCredential) GetType() string {
	return "JSON"
}

// ExtractField returns a field by dot-notation path, or nil if absent. The
// members of a JwtProof2020 proof other than jwt are not signed, and Verify
// does not hold proofPurpose, challenge or domain to the JWT: read what the
// signer stated from the JWT's claims.
func (e *JSONCredential) ExtractField(path string) any {
	if e.credentialData == nil {
		return nil
	}
	return extractFieldFromMap(e.credentialData, path)
}

func (e *JSONCredential) executeOptions(opts ...CredentialOpt) error {
	options := getOptions(opts...)

	// WithLegacyDocuments reads a credential whose every proof is a legacy hex
	// one as SDK v1.14.0 did. Every proof, not the first: a holder can add or
	// reorder proofs, but cannot take the issuer's multibase one away.
	legacyHex := liftsLegacyHex(options, e.credentialData)

	// Here, not only in the Parse functions: Verify holds a credential parsed
	// under WithLegacyDocuments to its own options.
	if err := requireParsedCredentialProperties(e.credentialData, legacyHex); err != nil {
		return err
	}

	if options.isCheckRevocation && !options.isVerifyProof {
		return fmt.Errorf("credential verification failed: WithCheckRevocation requires WithVerifyProof — the credential's proof must be verified before fetching its status list")
	}

	// The value limit walks the JSON, before any JSON-LD processing; the
	// scoped-context limit goes to json-gold with the proof check below.
	// Limits protect the verifier, so signing calls skip them.
	if options.isVerifyProof {
		if err := processor.CheckJSONLDLimits(
			map[string]interface{}(e.credentialData), options.jsonldLimits); err != nil {
			return fmt.Errorf("credential verification failed: %w", err)
		}
	}

	// Count the proofs before schema validation and proof verification run.
	if options.isVerifyProof {
		if err := (*jsonmap.JSONMap)(&e.credentialData).CheckProofCount(options.maxProofs); err != nil {
			return fmt.Errorf("credential verification failed: verify proof: %w", err)
		}
	}

	// The lossy canonical form below runs the old processor on whatever
	// context it is given, so the context is held to the bundled and
	// approved ones before it runs and before the DID is resolved; the check
	// after the proof would come too late (VC Data Integrity 1.0 §4.6). The
	// retry over the old canonical form runs that processor too, so it runs
	// only on a context that passes the same check; any other is refused
	// after the proof anyway.
	if options.isVerifyProof && legacyHex {
		if err := processor.ValidateContext(e.credentialData["@context"], options.knownContexts); err != nil {
			return fmt.Errorf("credential verification failed: %w", err)
		}
	}

	// Step 1: verify the proof first. The proof check works on the canonical
	// RDF of the document, so it accepts any equivalent JSON shape. All later
	// checks read the raw JSON by key name, so they need the compacted form.
	if options.isVerifyProof {
		isValid, err := (*jsonmap.JSONMap)(&e.credentialData).VerifyProof(
			options.resolver,
			options.proofVerificationMethod,
			jsonmap.WithExpectedProofPurpose(options.diProofPurpose()),
			jsonmap.WithDocumentKind(jsonmap.Credential),
			jsonmap.WithMaxProofs(options.maxProofs),
			jsonmap.WithJSONLDLimits(options.jsonldLimits),
			jsonmap.WithLossyLegacyHex(legacyHex),
			jsonmap.WithLegacyCanonicalForm(options.legacyDocuments &&
				processor.ValidateContext(e.credentialData["@context"], options.knownContexts) == nil),
		)
		if err != nil {
			return fmt.Errorf("credential verification failed: verify proof: %w", err)
		}
		if !isValid {
			return fmt.Errorf("credential verification failed: invalid proof")
		}
		// The JWT of a JwtProof2020 proof is checked as the JWT routes check
		// theirs once the signature holds: exp, nbf and aud bound the
		// signature, so they belong here and not to WithCheckExpiration, which
		// reads the document's dates. A Data Integrity proof's expires is the
		// same kind of bound.
		proofs, err := (*jsonmap.JSONMap)(&e.credentialData).VerifiedProofs(options.proofVerificationMethod)
		if err == nil {
			err = diproof.CheckExpires(proofs, options.leeway)
		}
		if err == nil {
			err = jwtproof.CheckClaims(proofs, options.leeway, options.expectedAudience)
		}
		if err != nil {
			return fmt.Errorf("credential verification failed: verify proof: %w", err)
		}

		// Step 2: the properties the SDK reads by name must say what the signed
		// document says (see vcCompactedForm). The raw data is not mutated.
		//
		// Only a proof over the canonical form lets the JSON-LD meaning differ
		// from what the keys say. A JwtProof2020 binds its body key by key, so
		// under it the form is a matter of the data model alone: the
		// conformance check below holds a 2.0 document to it.
		signsCanonical, err := e.verifyReceivedForm(options.knownContexts, options.jsonldLimits)
		if legacyHex && errors.Is(err, ErrNotCompactedForm) {
			// Read as v1.14.0 read it. Checking the form only in part would
			// not help: one undefined type added to the document stops the
			// check early.
			err = nil
		}
		if err != nil {
			return fmt.Errorf("credential verification failed: %w", err)
		}
		// VC Data Model 2.0 §7.1: once the proof holds, the document must be
		// a conforming one.
		if options.verifiesConformance() {
			covered := jsonldform.Covered{Terms: jsonmap.RefusesUndefinedTerms(proofs...), CompactedForm: signsCanonical}
			if err := requireConformingJSONLD(e.credentialData, vcdm.Options{}, covered, options.jsonldLimits); err != nil {
				return fmt.Errorf("credential verification failed: %w", err)
			}
		}
	}

	// Step 3: the remaining checks read the credential by name, which step 2
	// proved says what the signed document says. Schema validation runs after
	// the proof, so an unsigned credential costs no schema fetch.
	if options.isValidateSchema {
		if err := validateCredential(e.credentialData, options); err != nil {
			return fmt.Errorf("credential verification failed: validate credential: %w", err)
		}
	}

	// Revocation check runs after the proof is verified: an unsigned or
	// forged credential must not trigger a GET to the statusListCredential
	// URL the attacker chose.
	if options.isCheckRevocation {
		if err := checkRevocation(e.credentialData, options); err != nil {
			return fmt.Errorf("credential verification failed: check revocation: %w", err)
		}
	}

	// checkExpiration always runs sequentially after parallel validations
	if options.isCheckExpiration {
		// Without a proof check, the document's own window is reported
		// first, as before. With one, the JWT's exp and nbf already refused
		// in the proof step above.
		if err := checkExpiration(e.credentialData, options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
		// Without a proof check, nothing above read the JWT's exp and nbf,
		// so WithCheckExpiration reads them here, as on the VC 1.1 JWT route.
		if !options.isVerifyProof {
			proofs, err := (*jsonmap.JSONMap)(&e.credentialData).VerifiedProofs(options.proofVerificationMethod)
			if err == nil {
				err = jwtproof.CheckTimes(proofs, options.leeway)
			}
			if err != nil {
				return fmt.Errorf("failed to check expiration: %w", err)
			}
		}
	}

	return nil
}

// vcCompactedForm lists the properties SDK checks and readers take from a
// credential by name: validity dates (VC Data Model 2.0 and 1.1), the issuer,
// the nodes revocation, schema validation and rendering read, and the other
// members the data model holds to a rule. compactform.Check holds every member
// of a credential under a proof over the RDF; the lists also say what
// CheckSigned compares where the signature covers the JSON.
var vcCompactedForm = compactform.Rules{
	Single:         []string{"issuer", "validFrom", "validUntil", "issuanceDate", "expirationDate"},
	Nodes:          []string{"issuer", "credentialSubject", "credentialStatus", "credentialSchema", "renderMethod"},
	Read:           []string{"credentialStatus", "credentialSchema", "renderMethod"},
	Members:        []string{"relatedResource", "refreshService", "termsOfUse", "evidence", "confidenceMethod"},
	NamedVCDMTerms: true,
}

// ErrNotCompactedForm is returned, wrapped with the property path, when the
// JSON of a JSON-LD document does not say what its signed meaning says for a
// property the SDK reads by name. It is processor.ErrNotCompactedForm.
var ErrNotCompactedForm = processor.ErrNotCompactedForm

// ErrUnknownContext is returned when Verify refuses a credential whose proof
// is over its RDF and whose @context names a context neither bundled nor
// approved with WithKnownContexts (VC Data Integrity 1.0 §4.6). It is
// processor.ErrUnknownContext.
var ErrUnknownContext = processor.ErrUnknownContext

// verifyReceivedForm reports whether the credential's proof is over its RDF
// and, if so, holds it to its context and its compacted form as received
// (compactform.CheckReceived).
func (e *JSONCredential) verifyReceivedForm(approved []interface{}, limits processor.JSONLDLimits) (signsCanonical bool, err error) {
	m := (*jsonmap.JSONMap)(&e.credentialData)
	if signsCanonical, err = m.SignsCanonicalForm(); err != nil || !signsCanonical {
		return signsCanonical, err
	}
	body, err := m.ToMap()
	if err != nil {
		return true, fmt.Errorf("compact form check: serialize body: %w", err)
	}
	err = compactform.CheckReceived(body, vcCompactedForm, approved, limits)
	if errors.Is(err, ErrUnknownContext) {
		err = fmt.Errorf("%w; if you trust what it defines, pass the @context as signed to vc.WithKnownContexts, through vp.WithVCValidation for a credential in a presentation", err)
	}
	return true, err
}

// verifyCompactedForm refuses a credential whose JSON, for a property in
// vcCompactedForm, does not say what its signed meaning says. The raw data is
// never mutated.
func (e *JSONCredential) verifyCompactedForm(limits processor.JSONLDLimits) error {
	body, err := (*jsonmap.JSONMap)(&e.credentialData).ToMap()
	if err != nil {
		return fmt.Errorf("compact form check: serialize body: %w", err)
	}
	delete(body, "proof")
	return compactform.Check(body, vcCompactedForm, limits)
}
