package vc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/compactform"
	"github.com/pilacorp/go-credential-sdk/credential/internal/contextgate"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ctxhint"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jsonldform"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/legacydoc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/proofset"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

type JSONCredential struct {
	keptLoader
	credentialData CredentialData
}

var _ Credential = (*JSONCredential)(nil)

// NewJSONCredential builds a VC Data Model 2.0 credential, so its @context must
// start with the v2 context (§4.3). To sign a VC 1.1 document, give
// ParseJSONCredential the JSON with its issuanceDate, which CredentialContents
// does not hold.
//
// A term no context defines is refused when the credential is signed, not here:
// a build does not ask the loader of WithContextLoader for a context, only
// keeps it for the calls that do.
func NewJSONCredential(vcc CredentialContents, opts ...CredentialOpt) (*JSONCredential, error) {
	options, err := checkOptions(opts, optrules.Build, optrules.JSONLD)
	if err != nil {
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

	e := &JSONCredential{keptLoader: keptLoader{options.contextLoader}, credentialData: m}
	return e, e.executeOptions(opts...)
}

func ParseJSONCredential(rawJSON []byte, opts ...CredentialOpt) (*JSONCredential, error) {
	options, err := checkOptions(opts, optrules.Verify, optrules.JSONLD)
	if err != nil {
		return nil, err
	}
	decoded, err := vcdm.DecodeDocument(rawJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal credential: %w", err)
	}
	m := CredentialData(decoded)
	// executeOptions checks the members again; here a document refused for one
	// gets no credential back. A type without VerifiableCredential is left to
	// Verify, so that a credential an older release issued can be read and
	// hashed.
	if err := requireCredentialMembers(m); err != nil {
		return nil, err
	}
	if err := refusePresentationType(m["type"]); err != nil {
		return nil, err
	}
	e := &JSONCredential{keptLoader: keptLoader{options.contextLoader}, credentialData: m}

	if !options.isVerifyProof {
		if err := proofset.RequireProofFor((*jsonmap.JSONMap)(&e.credentialData), options.proofVerificationMethod); err != nil {
			return nil, fmt.Errorf("failed to parse credential: %w", err)
		}
	}
	return e, e.executeOptions(opts...)
}

// Required on every credential by VC Data Model 2.0 §4.3, §4.5, §4.7, §4.8.
var requiredCredentialProperties = []string{"@context", "type", "issuer", "credentialSubject"}

// requireCredentialProperties holds a credential of either data model version
// to what both require: those properties present, and a type naming a
// credential. The v2 @context URL is not among them: it would reject the
// VC 1.1 documents this SDK still signs when parsed.
func requireCredentialProperties(m CredentialData) error {
	if err := requireCredentialMembers(m); err != nil {
		return err
	}
	return vcdm.RequireCredentialType(m["type"])
}

// requireCredentialMembers refuses a credential without one of
// requiredCredentialProperties, or with an empty one.
func requireCredentialMembers(m CredentialData) error {
	for _, p := range requiredCredentialProperties {
		if isEmptyValue(m[p]) {
			return fmt.Errorf("credential is missing %s: %w", p, ErrNonConformingDocument)
		}
	}
	return nil
}

// refusePresentationType refuses a type that names a presentation, alone or
// beside a credential, whatever the options. It reads the JSON: under
// WithLegacyDocuments a hex signature does not cover how the type is spelled,
// so a presentation retyped with its full IRI is not refused here.
func refusePresentationType(typ interface{}) error {
	_, isPresentation, err := vcdm.TypeKind(typ)
	if err != nil {
		return err
	}
	if isPresentation {
		return fmt.Errorf("credential type names a presentation: %w", ErrNonConformingDocument)
	}
	return nil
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
func requireConformingToSign(m CredentialData, jsonld processor.JSONLDOptions) error {
	return requireConformingJSONLD(m, vcdm.Options{Sign: true}, jsonldform.Covered{CompactedForm: true}, jsonld)
}

// requireConformingToBuild holds a credential being built to the rules read by
// member name. What needs JSON-LD processing (the terms, the compacted form)
// waits for requireConformingToSign, so a build reads no context.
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
// WithVerificationMethodKey pins, or by default the assertionMethod VM
// verificationmethod.SelectDefaultSigningVM picks.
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
	if e == nil {
		return errNilCredential
	}
	if provider == nil {
		return fmt.Errorf("signer provider cannot be nil")
	}
	options, err := checkOptions(e.with(opts), optrules.Sign, optrules.JSONLD)
	if err != nil {
		return err
	}
	jsonld := options.pinToSign()

	// Before the options, which may ask the caller's loader for a schema.
	if err := requireConformingToSign(e.credentialData, jsonld); err != nil {
		return fmt.Errorf("cannot sign: %w", err)
	}
	if err := e.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}
	// Verify refuses a credential whose JSON is not in compacted form, so the
	// SDK does not sign one.
	if err := checkFormToSign(e.credentialData, dto.Proof{Type: jsonmap.DataIntegrityProof}, jsonld); err != nil {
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
			provider, vmURL, "assertionMethod", jsonmap.WithVMPublicKey(vmPub), jsonmap.WithContextLoader(jsonld.ContextLoader))
	}
	return m.AddECDSAProof(
		provider, vmURL, "assertionMethod", jsonmap.WithVMPublicKey(vmPub), jsonmap.WithContextLoader(jsonld.ContextLoader))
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

	return signerkey.JSONProofKey(context.Background(), issuer, signerkey.AssertionMethod, options.verificationMethodKey, options.resolver)
}

// GetSigningInput returns the SHA-256 digest of the canonicalized document
// body. For an ecdsa-rdfc-2019 proof, pass it to CreateProofSigning to obtain
// the digest the external signer signs.
//
// It does not hold the credential to its data model, nor refuse signed values that
// Verify refuses, such as two indexes and two lists for one status entry, nor one that
// embeds another which leads back to it when no proof tells them apart; AddCustomProof
// does, after the external signer has signed. A credential NewJSONCredential built
// conforms already, less its compacted form and those values; one that was parsed may not.
func (e *JSONCredential) GetSigningInput() ([]byte, error) {
	if e == nil {
		return nil, errNilCredential
	}
	return (*jsonmap.JSONMap)(&e.credentialData).DocumentDigest(e.jsonld())
}

// CreateProofSigning returns the 32-byte digest the external signer signs:
// SHA-256 of the section 3.2.4 hashData built from docHash and the proof options.
// A created or expires that is not a date-time string with a time zone and a
// year from 0000 to 9999 is an error (VC Data Integrity 1.0 §2.1): write it as
// 2026-01-01T00:00:00Z, or on a DataIntegrityProof leave it out. Handle that
// error: there is no digest to sign then. For a year outside that range it
// wraps ErrUnsupportedYear.
func (e *JSONCredential) CreateProofSigning(docHash []byte, proof *dto.Proof) ([]byte, error) {
	if e == nil {
		return nil, errNilCredential
	}
	hashData, err := (*jsonmap.JSONMap)(&e.credentialData).ProofHashData(docHash, proof, e.jsonld())
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(hashData)
	return digest[:], nil
}

// AddCustomProof attaches a proof signed outside the SDK, the last step of
// GetSigningInput → CreateProofSigning → sign → AddCustomProof.
//
// The proof is attached as given, members of proof.Extra included, apart from
// three things: this release issues base58btc ("z") ecdsa-rdfc-2019 values only,
// and the legacy hex form is refused; a high-S ECDSA signature is attached as its
// low-S twin (s replaced by n-s), since both verify and the SDK writes one form,
// but for an ecdsa-sd-2023 base signature, whose curve is not known here;
// and a list of one domain or previousProof is written as the string, which signs
// the same. A proof without a type, or with one that is not a string, is refused,
// and so is one whose created or expires Verify refuses for its form.
//
// Pass WithVerifyProof to have the proof checked before it is attached: the DID
// in proof.verificationMethod is resolved and the signature checked against
// that key, so a proof signed over the wrong digest or by the wrong key fails
// here rather than at whoever receives the credential. A proof at or past its
// expires is refused with jwt.ErrExpired, as Verify refuses it. A created without
// a time zone passes, as it does there; whoever writes the proof MUST state the
// zone (VC Data Integrity 1.0 §2.1). It costs one DID resolution; without the
// option the signature is not checked, as before. The credential is held to its data
// model either way (ErrNonConformingDocument).
// Only ecdsa-rdfc-2019 can be checked this way — see
// jsonmap.JSONMap.VerifyDetachedProof.
//
// A failed check leaves the credential exactly as it was.
func (e *JSONCredential) AddCustomProof(proof *dto.Proof, opts ...CredentialOpt) error {
	if e == nil {
		return errNilCredential
	}
	if proof == nil {
		return fmt.Errorf("proof cannot be nil")
	}
	options, err := checkOptions(e.with(opts), optrules.Attach, optrules.JSONLD)
	if err != nil {
		return err
	}
	jsonld := options.pinToSign()

	given := diproof.Normalize(*proof)
	if given.Type == jsonmap.DataIntegrityProof && given.Cryptosuite == jsonmap.ECDSARDFC2019 &&
		!strings.HasPrefix(given.ProofValue, jsonmap.MultibaseBase58BTCPrefix) {
		return fmt.Errorf("proofValue must be multibase base58btc (%q prefix); hex proofs are no longer issued", jsonmap.MultibaseBase58BTCPrefix)
	}
	if err := requireConformingToSign(e.credentialData, jsonld); err != nil {
		return fmt.Errorf("cannot attach proof: %w", err)
	}
	m := (*jsonmap.JSONMap)(&e.credentialData)

	// Before the content options, because this is the question the caller just
	// asked by handing over a proof, and before attaching, so a proof that does
	// not check out leaves nothing behind.
	if options.isVerifyProof {
		if err := m.VerifyDetachedProof(options.resolver, proof, jsonmap.WithExpectedProofPurpose(options.diProofPurpose()), jsonmap.WithJSONLDOptions(jsonld)); err != nil {
			return err
		}
		if err := diproof.CheckExpires([]dto.Proof{given}, options.leeway); err != nil {
			return err
		}
	}

	if err := e.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}
	if err := checkFormToSign(e.credentialData, given, jsonld); err != nil {
		return fmt.Errorf("cannot attach proof: %w", err)
	}

	return m.AddCustomProof(proof)
}

func (e *JSONCredential) Verify(opts ...CredentialOpt) error {
	if e == nil {
		return errNilCredential
	}
	if err := checkVerifyOptions(opts, optrules.JSONLD); err != nil {
		return err
	}
	return e.executeOptions(append(e.with(opts), WithVerifyProof())...)
}

func (e *JSONCredential) Serialize() (any, error) {
	if e == nil {
		return nil, errNilCredential
	}
	// Check if credential has proof
	if e.credentialData["proof"] == nil {
		return nil, fmt.Errorf("credential must have proof before serialization")
	}

	return (*jsonmap.JSONMap)(&e.credentialData).ToMap()
}

// Hash returns the SHA-256 hash (hex-encoded) of the JSON-LD canonicalized (URDNA2015)
// full credential, including the proof field — the value anchored as a Merkle
// leaf. A multibase proof ("z" / "u", Data Integrity) is
// hashed with processor.Canonicalize; any other proof keeps CanonicalizeFull,
// so its digest changes only for the cases README lists under "Upgrading from
// piprate/json-gold"; LegacyHash returns the earlier digest. Only the first
// proof decides.
//
// Hash loads every @context the credential names, approved or not, those the
// SDK does not bundle from the loader the credential was built or parsed with
// (WithContextLoader). For a
// credential you received, call Verify first: with a proof over its RDF it
// refuses one that names a @context you have not approved, with
// ErrUnknownContext, before it reads the type: when it refuses a credential
// whose type lacks VerifiableCredential with ErrNonConformingDocument, the
// contexts have passed. Any other error says nothing about them. With
// JwtProof2020 proofs only, Verify does not refuse a credential for its
// contexts, and a holder can add a @context to the proof:
// first pass every member named @context, at any depth but not inside a @context
// value, which is judged whole, to processor.ValidateContext, with a loader
// that answers only the contexts you chose in processor.JSONLDOptions.
//
// A legacy hex proof signs the body only, with or without WithLegacyDocuments.
// Whoever holds the credential can change or add members of the proof such as
// created and nonce, list the proof twice or re-spell proofValue, and it still
// verifies, often with another Hash. A Hash that matches a stored one vouches
// only for the body statements the proof signs, and only when Verify passes
// without WithLegacyDocuments: it leaves out whatever the @context does not
// define, in the body and in the proof (created, under credentials/v1 alone).
//
// Other credentials can have more than one Hash too. An ECDSA signature (r, s)
// has a valid twin (r, n-s), and the SDK's verifiers accept both on every
// credential suite. A holder can also list a proof twice, and a JwtProof2020
// signs no member of the proof but jwt, so created can be added or changed. So
// for no credential take a Hash that matches no stored one for a different
// credential.
func (e *JSONCredential) Hash() (string, error) {
	if e == nil {
		return "", errNilCredential
	}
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
		canonical, err := processor.Canonicalize(full, e.jsonld())
		if err != nil {
			return "", fmt.Errorf("failed to canonicalize credential: %w", explainEmptyCanonicalForm(e.credentialData, err))
		}
		sum := sha256.Sum256(canonical)
		digest = sum[:]
	} else {
		var err error
		if digest, err = m.CanonicalizeFull(e.jsonld()); err != nil {
			return "", fmt.Errorf("failed to canonicalize credential: %w", explainEmptyCanonicalForm(e.credentialData, err))
		}
	}

	return hex.EncodeToString(digest), nil
}

func (e *JSONCredential) GetContents() ([]byte, error) {
	if e == nil {
		return nil, errNilCredential
	}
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

	// Here too, not only in a build and a parse: Derive returns a credential
	// neither has read, and WithLegacyDocuments skips the conformance check
	// that would miss the member.
	if err := requireCredentialMembers(e.credentialData); err != nil {
		return err
	}

	if err := options.requireProofBeforeStatus(); err != nil {
		return err
	}

	// The value and path limits walk the JSON, before any JSON-LD processing; the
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

	// The context validation of VC Data Integrity 1.0 §4.6 runs before the
	// proof: checking the proof resolves the DID and loads the contexts the
	// credential names, and until then anyone may have written it.
	legacyOpts, jsonld := legacydoc.Options(options.acceptsLegacyDocuments(), legacyHex, options.pinJSONLD())
	if options.isVerifyProof {
		if err := contextgate.Check((*jsonmap.JSONMap)(&e.credentialData), options.knownContexts, nil, jsonld); err != nil {
			return fmt.Errorf("credential verification failed: %w", contextHint(err))
		}
		// The gate passes a proof list it cannot read. Report it here, or the type
		// error below would say that the contexts passed.
		if _, err := (*jsonmap.JSONMap)(&e.credentialData).Proofs(); err != nil {
			return fmt.Errorf("credential verification failed: verify proof: failed to parse proof: %w", err)
		}
		// The type after the contexts: a caller who hashes a credential refused
		// for its type has to learn first that it names a context to be loaded.
		// Here as well as in the conformance check, which WithLegacyDocuments
		// skips: under it only a legacy hex credential may lack the type.
		if !legacyHex {
			if err := vcdm.RequireCredentialType(e.credentialData["type"]); err != nil {
				return err
			}
		}
	}

	// Step 1: verify the proof first. The proof check works on the canonical
	// RDF of the document, so it accepts any equivalent JSON shape. All later
	// checks read the raw JSON by key name, so they need the compacted form, and the values the proof signs.
	var signed *diproof.Node
	if options.isVerifyProof {
		var form []string
		proofOpts := append([]jsonmap.ProofVerifyOpt{
			jsonmap.WithExpectedProofPurpose(options.diProofPurpose()),
			jsonmap.WithDocumentKind(jsonmap.Credential),
			jsonmap.WithMaxProofs(options.maxProofs),
			jsonmap.WithAcceptKey(options.keyRule.AcceptKey()),
			jsonmap.WithJSONLDOptions(jsonld),
			diproof.CollectSigned(&form).(jsonmap.ProofVerifyOpt),
		}, legacyOpts...)
		isValid, err := (*jsonmap.JSONMap)(&e.credentialData).VerifyProof(
			options.resolver, options.proofVerificationMethod, proofOpts...)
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
		proofs, err := proofset.VerifiedProofs((*jsonmap.JSONMap)(&e.credentialData), options.proofVerificationMethod)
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
		signsCanonical, err := e.verifyReceivedForm(options.compactedForm(), jsonld)
		if legacyHex && errors.Is(err, ErrNotCompactedForm) {
			// Read as v1.14.0 read it. Checking the form only in part would
			// not help: one undefined type added to the document stops the
			// check early.
			err = nil
		}
		// A credential read as v1.14.0 read it is read from its JSON alone.
		if err == nil && !legacyHex {
			signed, err = diproof.SignedDocument(form, "VerifiableCredential", e.credentialData, false)
		}
		if err != nil {
			return fmt.Errorf("credential verification failed: %w", err)
		}
		// VC Data Model 2.0 §7.1: once the proof holds, the document must be
		// a conforming one.
		if options.verifiesConformance() {
			covered := jsonldform.Covered{Terms: proofset.RefusesUndefinedTerms(proofs...), CompactedForm: signsCanonical}
			if err := requireConformingJSONLD(e.credentialData, vcdm.Options{}, covered, jsonld); err != nil {
				return fmt.Errorf("credential verification failed: %w", err)
			}
			if err := options.relatedDigests(e.credentialData, signed).CheckContexts(jsonld); err != nil {
				return fmt.Errorf("credential verification failed: %w", err)
			}
		}
		// Last, so the option changes only what happens to a credential every
		// check above accepts.
		if !options.issuerMatchWaived {
			if err := proofset.RequireSigner(e.credentialData, proofs, "issuer", ErrSignerNotIssuer, acceptOtherSigner); err != nil {
				return fmt.Errorf("credential verification failed: %w", err)
			}
		}
	}

	// Step 3: the remaining checks read the credential by name, and the values the proof signs.
	return checkAfterProof(e.credentialData, options, afterProof{signed: signed, tokenTimes: func() error {
		proofs, err := proofset.VerifiedProofs((*jsonmap.JSONMap)(&e.credentialData), options.proofVerificationMethod)
		if err != nil {
			return err
		}
		return jwtproof.CheckTimes(proofs, options.leeway)
	}})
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

// compactedForm returns the rules Verify holds the form of the credential to. An
// entry without statusSize has one bit, so when the status is checked an entry must
// hold by that name any size the credential states for it. A credential without a
// date has no limit on that side, so when the dates are checked it must hold by its
// name any it states. validFrom and validUntil need no such rule: v1 and v2 define
// both, and NamedVCDMTerms holds them to those names.
func (o *credentialOptions) compactedForm() compactform.Rules {
	rules := vcCompactedForm
	rules.Defaulted = map[string][]string{}
	if o.isCheckRevocation {
		rules.Defaulted["credentialStatus"] = []string{"statusSize"}
	}
	if o.isCheckExpiration {
		rules.Defaulted[""] = []string{vcdm.IssuanceDate, vcdm.ExpirationDate}
	}
	return rules
}

// ErrNotCompactedForm is returned, wrapped with the property path, when the
// JSON of a JSON-LD document does not say what its signed meaning says for a
// property the SDK reads by name, or what is signed gives one object values the SDK
// cannot tell apart, or when the credential embeds another one that leads back to it
// and the proofs do not tell which is the document. It is
// processor.ErrNotCompactedForm.
//
// To issue a credential that embeds such another one, have the issuer of the
// embedded one sign that one, leave out any proof of the credential that is
// quoted in it, and sign the credential under a suite that signs every
// statement, such as ecdsa-rdfc-2019, not ecdsa-sd-2023. The SDK does not
// verify the embedded proof. Or leave out the link back, or carry the second
// credential beside the first in a presentation.
var ErrNotCompactedForm = processor.ErrNotCompactedForm

// ErrUnknownContext is returned when Verify refuses a credential whose proof
// is over its RDF and which names, at its root or anywhere below, a @context
// neither bundled, nor answered by the loader of WithContextLoader, nor approved
// with WithKnownContexts (VC Data Integrity 1.0 §4.6). It is returned before the
// DID is resolved. It is processor.ErrUnknownContext.
var ErrUnknownContext = processor.ErrUnknownContext

// ErrEmptyContext is the ErrUnknownContext of a @context below the root that is
// null or an empty array, which WithKnownContexts cannot approve; a credential
// without @context fails an earlier check. It is processor.ErrEmptyContext.
var ErrEmptyContext = processor.ErrEmptyContext

// ErrInvalidContextEntry is the ErrUnknownContext of a @context, not approved,
// with an entry that is a number, a boolean or an array. It is
// processor.ErrInvalidContextEntry.
var ErrInvalidContextEntry = processor.ErrInvalidContextEntry

// verifyReceivedForm reports whether the credential's proof is over its RDF
// and, if so, holds it to its compacted form as received. Its @context has
// passed contextgate.Check, so the names mean what the verifier approved.
func (e *JSONCredential) verifyReceivedForm(rules compactform.Rules, jsonld processor.JSONLDOptions) (signsCanonical bool, err error) {
	m := (*jsonmap.JSONMap)(&e.credentialData)
	if signsCanonical, err = proofset.SignsCanonicalForm(m); err != nil || !signsCanonical {
		return signsCanonical, err
	}
	return true, e.verifyCompactedForm(rules, jsonld)
}

// acceptOtherSigner ends the refusal of a credential another DID than its
// issuer signed.
const acceptOtherSigner = "; to accept another signer pass vc.WithIssuerMatchNotRequired, through vp.WithVCValidation for a credential in a presentation"

// contextHint tells the caller of a refused @context which option approves
// it; any other error, and a refusal approving cannot help with
// (ctxhint.Approvable), is returned unchanged.
func contextHint(err error) error {
	if !ctxhint.Approvable(err) {
		return err
	}
	return fmt.Errorf("%w; if you trust what it defines, pass the @context as signed to vc.WithKnownContexts, through vp.WithVCValidation for a credential in a presentation", err)
}

// verifyCompactedForm refuses a credential whose JSON, for a property in
// rules, does not say what its signed meaning says. The raw data is
// never mutated.
func (e *JSONCredential) verifyCompactedForm(rules compactform.Rules, jsonld processor.JSONLDOptions) error {
	body, err := (*jsonmap.JSONMap)(&e.credentialData).ToMap()
	if err != nil {
		return fmt.Errorf("compact form check: serialize body: %w", err)
	}
	delete(body, "proof")
	return compactform.Check(body, rules, jsonld)
}
