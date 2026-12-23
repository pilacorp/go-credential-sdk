package vp

import (
	"context"
	"crypto/sha256"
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
	"github.com/pilacorp/go-credential-sdk/credential/internal/ctxhint"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jsonldform"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/legacydoc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

type JSONPresentation struct {
	presentationData PresentationData
}

var _ Presentation = (*JSONPresentation)(nil)

// NewJSONPresentation builds a presentation to secure with an embedded proof.
// A term no context defines is refused when the presentation is signed, not
// here, unless a 2.0 @context names undefined-terms/v2 elsewhere than last: such
// a presentation is expanded here, which fetches any context the SDK does not
// bundle.
func NewJSONPresentation(vpc PresentationContents, opts ...PresentationOpt) (*JSONPresentation, error) {
	if _, err := checkOptions(opts, optrules.Build, optrules.JSONLD); err != nil {
		return nil, err
	}
	m, err := serializePresentationContents(&vpc, carryForJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize presentation contents: %w", err)
	}
	if err := checkCarriedCredentials(m); err != nil {
		return nil, err
	}
	if err := requireConformingToBuild(m); err != nil {
		return nil, err
	}

	e := &JSONPresentation{presentationData: m}

	return e, e.executeOptions(opts...)
}

// checkCarriedCredentials holds a JSON presentation's credentials to what it
// can carry, for build, signing and verification, in three checks. Each entry
// is an object, VCDM 2.0 §4.13:
// verifiableCredential values "MUST NOT be non-object values such as numbers,
// strings, or URLs"; a token string gives JSON-LD no statements, so the
// presentation's proof could not cover it. An envelope needs the v2-first
// @context (requireV2ForEnvelopes), and holds to the envelope rules reading
// applies (openEnvelopedEntries).
func checkCarriedCredentials(m PresentationData) error {
	value, present := m["verifiableCredential"]
	if !present || value == nil {
		return nil
	}
	list, isList := value.([]interface{})
	if !isList {
		list = []interface{}{value}
	}
	for i, entry := range list {
		// A nil map is no object: it encodes as null.
		if object, isObject := entry.(map[string]interface{}); !isObject || object == nil {
			kind := fmt.Sprintf("a %T", entry)
			if isObject {
				kind = "a nil map, which encodes as null"
			}
			return fmt.Errorf("%w: credential at index %d is %s, not an object; NewJSONPresentation carries "+
				"a *vc.JOSECredential (vc+jwt, vc+sd-jwt) or a *vc.COSECredential (vc+cose) as an "+
				"EnvelopedVerifiableCredential, and a VC 1.1 JWT goes in NewJWTPresentation",
				ErrCredentialNotCarried, i, kind)
		}
	}
	if err := requireV2ForEnvelopes(m); err != nil {
		return err
	}
	// The envelope rules ParseJSONPresentation reads by (VCDM 2.0 §4.13): an
	// envelope a caller's own credential serializes to was built and signed
	// though the SDK refused it when read back.
	return openEnvelopedEntries(m)
}

// requireV2ForEnvelopes holds a JSON presentation that carries an enveloped
// credential to a @context starting with the v2 context. An enveloped
// credential exists only in VCDM 2.0 (§4.13), and a VCDM 2.0 presentation's
// @context MUST start with the v2 context (§4.3). Beside a v1 presentation
// context the envelope's v2 context would also redefine protected terms when
// the Data Integrity proof canonicalizes, so the proof could not be made
// (vp+jwt holds its whole payload to v2 first anyway, in requireV2Presentation). A VC 1.1 JWT
// presentation is signed over its bytes, not canonicalized, and is not held
// to it. One check for build, read and every signing path: applied at build
// only, a presentation NewJSONPresentation refuses was read, signed and
// verified when it came from elsewhere.
func requireV2ForEnvelopes(m PresentationData) error {
	if vcdm.StartsWithV2(m["@context"]) {
		return nil
	}
	list, isList := m["verifiableCredential"].([]interface{})
	if !isList {
		list = []interface{}{m["verifiableCredential"]}
	}
	for i, entry := range list {
		if obj, ok := entry.(map[string]interface{}); ok && vcdm.IsEnvelope(obj) {
			return fmt.Errorf("%w: credential at index %d is enveloped, "+
				"which needs the presentation's @context to start with %s",
				ErrCredentialNotCarried, i, vcdm.ContextV2)
		}
	}
	return nil
}

func ParseJSONPresentation(rawJSON []byte, opts ...PresentationOpt) (*JSONPresentation, error) {
	if _, err := checkOptions(opts, optrules.Verify, optrules.JSONLD); err != nil {
		return nil, err
	}
	if len(rawJSON) == 0 {
		return nil, fmt.Errorf("JSON string is empty")
	}

	if !isJSONPresentation(rawJSON) {
		return nil, fmt.Errorf("invalid JSON format")
	}

	var m PresentationData
	if err := json.Unmarshal(rawJSON, &m); err != nil {
		return nil, fmt.Errorf("failed to unmarshal presentation: %w", err)
	}
	if err := vcdm.RequirePresentationType(m["type"]); err != nil {
		return nil, err
	}
	if err := checkCredentialMember(m); err != nil {
		return nil, err
	}
	// The @context before the envelopes: it costs nothing, and opening each
	// envelope decodes its header.
	if err := requireV2ForEnvelopes(m); err != nil {
		return nil, err
	}
	if err := openEnvelopedEntries(m); err != nil {
		return nil, err
	}

	e := &JSONPresentation{presentationData: m}

	return e, e.executeOptions(opts...)
}

// Deprecated: prefer AddProofByProvider with a signer provider; this legacy signing helper may be removed in a future release.
func (e *JSONPresentation) AddProof(priv string, opts ...PresentationOpt) error {
	p256Signer, err := signer.NewP256ProviderFromHex(priv)
	if err != nil {
		return fmt.Errorf("failed to create P-256 signer: %w", err)
	}
	return e.AddProofByProvider(p256Signer, opts...)
}

// AddProofByProvider signs the presentation, bound to the VM
// WithVerificationMethodKey pins, or by default the holder's only VM / latest
// active authentication VM (verificationmethod.SelectDefaultSigningVM).
//
// The proof suite follows the verification method's key: a P-256 key produces
// an ecdsa-rdfc-2019 proof, a secp256k1 key an EcdsaSecp256k1Signature2019 one.
// The second suite needs its terms defined, so its @context is added to the
// presentation unless it already defines them.
//
// Verification also accepts secp256k1, legacy hex proofValues and
// JsonWebSignature2020 (ES256 or PS256). A JsonWebSignature2020 proof made
// before the SDK signed its proof options does not verify.
//
// A resolver is REQUIRED at signing time: the SDK reads the VM's key type from
// the resolved DID document.
func (e *JSONPresentation) AddProofByProvider(provider signer.SignerProvider, opts ...PresentationOpt) error {
	if provider == nil {
		return fmt.Errorf("signer provider cannot be nil")
	}
	if _, err := checkOptions(opts, optrules.Sign, optrules.JSONLD); err != nil {
		return err
	}
	if err := checkCarriedCredentials(e.presentationData); err != nil {
		return err
	}
	// Before the options, which may resolve DIDs and check the credentials.
	if err := requireConformingToSign(e.presentationData); err != nil {
		return fmt.Errorf("cannot sign: %w", err)
	}

	if err := e.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}
	// Verify refuses a presentation whose JSON is not in compacted form, so
	// the SDK does not sign one.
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

	options := getOptions(opts...)
	suite, err := jsonmap.SigningSuiteForKey(kind)
	if err != nil {
		return err
	}
	m := (*jsonmap.JSONMap)(&e.presentationData)

	vmPub, err := verificationmethod.ECPubFromVM(vm)
	if err != nil {
		return fmt.Errorf("verification method %q: %w", errtext.Clip(vmURL), err)
	}

	proofOpts := []jsonmap.ProofOpt{
		jsonmap.WithVMPublicKey(vmPub),
		jsonmap.WithChallenge(options.challenge),
		jsonmap.WithDomain(options.domain),
	}

	if suite == jsonmap.EcdsaSecp256k1Signature2019 {
		return m.AddEcdsaSecp256k1Proof(provider, vmURL, "authentication", proofOpts...)
	}
	return m.AddECDSAProof(provider, vmURL, "authentication", proofOpts...)
}

// resolveSigningVMEntry resolves the verification method to sign with (pinned
// kid > SelectDefaultSigningVM for authentication) and returns the entry so the caller
// can read its key type and choose the cryptosuite.
func (e *JSONPresentation) resolveSigningVMEntry(opts ...PresentationOpt) (*verificationmethod.VerificationMethodEntry, string, error) {
	holder, ok := jsonmap.DIDFromField(e.presentationData["holder"])
	if !ok {
		return nil, "", fmt.Errorf("holder is missing or invalid")
	}

	options := getOptions(opts...)

	return verificationmethod.ResolveSigningVM(context.Background(), holder, "authentication", options.verificationMethodKey, options.resolver)
}

// GetSigningInput returns the SHA-256 digest of the canonicalized document
// body. For an ecdsa-rdfc-2019 proof, pass it to CreateProofSigning to obtain
// the digest the external signer signs.
//
// It does not hold the presentation to its data model; AddCustomProof does,
// after the external signer has signed. A presentation NewJSONPresentation
// built conforms already, less its compacted form; one that was parsed may not.
func (e *JSONPresentation) GetSigningInput() ([]byte, error) {
	if err := checkCarriedCredentials(e.presentationData); err != nil {
		return nil, err
	}
	return (*jsonmap.JSONMap)(&e.presentationData).DocumentDigest()
}

// CreateProofSigning returns the 32-byte digest the external signer signs:
// SHA-256 of the section 3.2.4 hashData built from docHash and the proof options.
func (e *JSONPresentation) CreateProofSigning(docHash []byte, proof *dto.Proof) ([]byte, error) {
	hashData, err := (*jsonmap.JSONMap)(&e.presentationData).ProofHashData(docHash, proof)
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
// here rather than at the verifier. A proof at or past its expires is refused
// with jwt.ErrExpired, as Verify refuses it. It costs one DID resolution;
// without the option the proof is not checked, as before. The presentation is
// held to its data model either way (ErrNonConformingDocument). Only
// ecdsa-rdfc-2019 can be checked this way — see
// jsonmap.JSONMap.VerifyDetachedProof.
//
// The check covers proof.challenge and proof.domain too, since both are part of
// the proof configuration the signature commits to.
//
// A failed check leaves the presentation exactly as it was.
func (e *JSONPresentation) AddCustomProof(proof *dto.Proof, opts ...PresentationOpt) error {
	if proof == nil {
		return fmt.Errorf("proof cannot be nil")
	}
	options, err := checkOptions(opts, optrules.Attach, optrules.JSONLD)
	if err != nil {
		return err
	}
	if err := checkCarriedCredentials(e.presentationData); err != nil {
		return err
	}

	if proof.Type == jsonmap.DataIntegrityProof && proof.Cryptosuite == jsonmap.ECDSARDFC2019 &&
		!strings.HasPrefix(proof.ProofValue, jsonmap.MultibaseBase58BTCPrefix) {
		return fmt.Errorf("proofValue must be multibase base58btc (%q prefix); hex proofs are no longer issued", jsonmap.MultibaseBase58BTCPrefix)
	}
	if err := requireConformingToSign(e.presentationData); err != nil {
		return fmt.Errorf("cannot attach proof: %w", err)
	}
	m := (*jsonmap.JSONMap)(&e.presentationData)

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

func (e *JSONPresentation) Verify(opts ...PresentationOpt) error {
	if _, err := checkOptions(opts, optrules.Verify, optrules.JSONLD); err != nil {
		return err
	}
	opts = append(verifyOptions(opts), WithVerifyProof())

	return e.executeOptions(opts...)
}

func (e *JSONPresentation) Serialize() (interface{}, error) {
	// Check if presentation has proof
	if e.presentationData["proof"] == nil {
		return nil, fmt.Errorf("presentation must have proof before serialization")
	}

	// Return the JSON presentation object directly
	return map[string]interface{}(e.presentationData), nil
}

func (e *JSONPresentation) GetContents() ([]byte, error) {
	return (*jsonmap.JSONMap)(&e.presentationData).ToJSON()
}

func (e *JSONPresentation) GetType() string {
	return "JSON"
}

// ExtractField returns a field by dot-notation path, or nil if absent. The
// members of a JwtProof2020 proof other than jwt are not signed, and Verify
// does not hold proofPurpose, challenge or domain to the JWT: read what the
// signer stated from the JWT's claims.
func (e *JSONPresentation) ExtractField(path string) interface{} {
	return extractFieldFromMap(e.presentationData, path)
}

func (e *JSONPresentation) executeOptions(opts ...PresentationOpt) error {
	options := getOptions(opts...)

	// The value limit walks the JSON, before any JSON-LD processing; the
	// scoped-context limit goes to json-gold with the proof check below.
	// Limits protect the verifier, so signing calls skip them.
	if options.isVerifyProof {
		if err := processor.CheckJSONLDLimits(
			map[string]interface{}(e.presentationData), options.jsonldLimits); err != nil {
			return fmt.Errorf("failed to verify presentation: %w", err)
		}
	}

	// Count the presentation's proofs before anything else is verified, so an
	// oversized set costs no proof or credential verification.
	if options.isVerifyProof {
		if err := (*jsonmap.JSONMap)(&e.presentationData).CheckProofCount(options.maxProofs); err != nil {
			return fmt.Errorf("failed to verify presentation: %w", err)
		}
	}
	if err := checkCredentialCount(PresentationData(e.presentationData), options); err != nil {
		return fmt.Errorf("failed to verify presentation: %w", err)
	}

	// VCDM 2.0 §4.13 holds for a received presentation as for a built one: a
	// string credential gives a Data Integrity proof nothing to cover. It reads
	// the JSON only, so it runs before the proof. One secured only by
	// JwtProof2020 is left to the conformance check, which refuses it under the
	// 2.0 context and not under 1.1; a proof list SignsCanonicalForm cannot read
	// is reported by VerifyProof below.
	if options.isVerifyProof {
		if err := checkCarriedCredentials(e.presentationData); err != nil {
			if signs, perr := (*jsonmap.JSONMap)(&e.presentationData).SignsCanonicalForm(); perr == nil && signs {
				return fmt.Errorf("failed to verify presentation: %w", err)
			}
		}
	}

	// WithLegacyDocuments reads the presentation's own proof as it reads a
	// credential's (vc.WithLegacyDocuments): a presentation whose every proof
	// is a legacy hex one is checked over the lossy form too, and any other
	// proof over the form an older SDK signed, once the @context is known.
	legacyHex := liftsLegacyHex(options, e.presentationData)

	// As for a credential: under WithLegacyDocuments the context is held to
	// the bundled and approved ones before the proof and before the DID is
	// resolved (VC Data Integrity 1.0 §4.6); without it the gate changes
	// nothing.
	jsonldLimits := options.jsonldLimits
	var legacyOpts []jsonmap.ProofVerifyOpt
	if options.isVerifyProof {
		var err error
		var carried []interface{}
		if options.acceptsLegacyDocuments() {
			carried = carriedContexts(options)
		}
		legacyOpts, jsonldLimits, err = legacydoc.Gate(options.acceptsLegacyDocuments(),
			e.presentationData, legacyHex, options.knownContexts, carried, options.jsonldLimits)
		if err != nil {
			return fmt.Errorf("failed to verify presentation: %w", gateContextHint(err, options.isValidateVC))
		}
	}

	// Step 1: verify the proof first. The proof check works on the canonical
	// RDF, so it accepts any equivalent JSON shape. All later checks read the
	// raw JSON by key name, so they need the compacted form.
	if options.isVerifyProof {
		if err := requireVerifier(options); err != nil {
			return fmt.Errorf("failed to verify presentation: %w", err)
		}
		proofOpts := append([]jsonmap.ProofVerifyOpt{
			jsonmap.WithExpectedProofPurpose(options.diProofPurpose()),
			jsonmap.WithDocumentKind(jsonmap.Presentation),
			jsonmap.WithMaxProofs(options.maxProofs),
			jsonmap.WithJSONLDLimits(jsonldLimits),
		}, legacyOpts...)
		isValid, err := (*jsonmap.JSONMap)(&e.presentationData).VerifyProof(
			options.resolver, options.proofVerificationMethod, proofOpts...)
		if err != nil {
			return fmt.Errorf("failed to verify presentation: %w", err)
		}
		if !isValid {
			return fmt.Errorf("invalid proof")
		}

		// The properties the SDK reads by name must say what the signed
		// document says (see vpCompactedForm). As for a credential, a
		// JwtProof2020 binds its body key by key, and the conformance check
		// below holds a 2.0 document to its form.
		signsCanonical, err := e.verifyReceivedForm(options.knownContexts, jsonldLimits)
		if legacyHex && errors.Is(err, ErrNotCompactedForm) {
			// Read as v1.14.0 read it, as for a legacy hex credential.
			err = nil
		}
		if err != nil {
			return fmt.Errorf("failed to verify presentation: %w", err)
		}
		// A Data Integrity proof binds the presentation until its expires, and
		// the JWT of a JwtProof2020 proof by its exp and nbf, once the
		// signature holds; the JWT's nonce and aud are read by
		// checkChallengeAndDomain.
		proofs, err := (*jsonmap.JSONMap)(&e.presentationData).VerifiedProofs(options.proofVerificationMethod)
		if err == nil {
			err = diproof.CheckExpires(proofs, options.leeway)
		}
		if err == nil {
			err = jwtproof.CheckTimes(proofs, options.leeway)
		}
		if err != nil {
			return fmt.Errorf("failed to verify presentation: %w", err)
		}
		if err := e.checkChallengeAndDomain(options); err != nil {
			return fmt.Errorf("failed to verify presentation: %w", err)
		}
		// The proof holds, so the document is held to its data model
		// (verifiesConformance).
		if options.verifiesConformance() {
			covered := jsonldform.Covered{Terms: jsonmap.RefusesUndefinedTerms(proofs...), CompactedForm: signsCanonical}
			if err := requireConformingJSONLD(e.presentationData, vcdm.Options{}, covered, options.jsonldLimits); err != nil {
				return fmt.Errorf("failed to verify presentation: %w", err)
			}
		}
	}

	// The embedded credentials and the presentation's dates are checked after
	// its proof.
	if options.isValidateVC {
		if err := verifyCredentials(PresentationData(e.presentationData), options); err != nil {
			return fmt.Errorf("failed to verify presentation: %w", err)
		}
	}

	// Expiry runs after the proof, as for a credential: a forged document is
	// reported as a proof failure, not as an expired one.
	if options.isCheckExpiration {
		// Without a proof check, the document's own window is reported
		// first, as before. With one, the JWT's exp and nbf already refused
		// in the proof step above.
		if err := checkExpiration(PresentationData(e.presentationData), options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
		// Without a proof check, nothing above read the JWT's exp and nbf,
		// so WithCheckExpiration reads them here, as on the VC 1.1 JWT route.
		if !options.isVerifyProof {
			proofs, err := (*jsonmap.JSONMap)(&e.presentationData).VerifiedProofs(options.proofVerificationMethod)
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

// vpCompactedForm lists the properties SDK checks take from a presentation by
// name. compactform.Check holds every other member too. Embedded credentials
// are compared by number only: each one is a signed document verified on its
// own.
var vpCompactedForm = compactform.Rules{
	OwnSingle: [][]string{{"validFrom", "issuanceDate"}, {"validUntil", "expirationDate"}},
	Nodes:     []string{"holder"},
	Counts:    []string{"verifiableCredential"},
	Members:   []string{"termsOfUse", "refreshService", "renderMethod", "confidenceMethod"},
}

// ErrNotCompactedForm is returned, wrapped with the property path, when the
// JSON of a JSON-LD document does not say what its signed meaning says for a
// property the SDK reads by name. It is processor.ErrNotCompactedForm.
var ErrNotCompactedForm = processor.ErrNotCompactedForm

// ErrUnknownContext is returned when Verify refuses a presentation whose proof
// is over its RDF and whose @context names a context neither bundled nor
// approved (VC Data Integrity 1.0 §4.6; WithKnownContexts says which values
// approve which nodes). It is
// processor.ErrUnknownContext.
var ErrUnknownContext = processor.ErrUnknownContext

// ErrEmptyContext is the ErrUnknownContext of a presentation or a node with no
// @context or an empty one, from the check WithLegacyDocuments runs before the
// proof; without the option such a presentation fails canonicalization first.
// It is processor.ErrEmptyContext.
var ErrEmptyContext = processor.ErrEmptyContext

// ErrInvalidContextEntry is the ErrUnknownContext of a @context, not approved,
// with an entry that is a number, a boolean or an array, from the check
// WithLegacyDocuments runs before the proof; without the option such a node fails
// canonicalization first. It is processor.ErrInvalidContextEntry.
var ErrInvalidContextEntry = processor.ErrInvalidContextEntry

// verifyReceivedForm reports whether the presentation's proof is over its RDF
// and, if so, holds it to its context and its compacted form as received
// (compactform.CheckReceived).
func (e *JSONPresentation) verifyReceivedForm(approved []interface{}, limits processor.JSONLDLimits) (signsCanonical bool, err error) {
	m := (*jsonmap.JSONMap)(&e.presentationData)
	if signsCanonical, err = m.SignsCanonicalForm(); err != nil || !signsCanonical {
		return signsCanonical, err
	}
	body, err := m.ToMap()
	if err != nil {
		return true, fmt.Errorf("compact form check: serialize body: %w", err)
	}
	err = compactform.CheckReceived(body, vpCompactedForm, approved, limits)
	if ctxhint.Approvable(err) {
		err = fmt.Errorf("%w; if you trust what it defines, pass the presentation's @context as signed to vp.WithKnownContexts", err)
	}
	return true, err
}

// gateContextHint tells the caller of a @context the legacy gate refused
// which option approves it; any other error, and a refusal approving cannot
// help with (ctxhint.Approvable), is returned unchanged. The vp
// list never reaches a carried credential's own check, so while the carried
// credentials are verified a node under the root member verifiableCredential
// is approved through vc.WithKnownContexts.
func gateContextHint(err error, carriedVerified bool) error {
	if !ctxhint.Approvable(err) {
		return err
	}
	if carriedVerified {
		return fmt.Errorf("%w; if you trust what it defines, pass the @context as signed to vp.WithKnownContexts; for one under /verifiableCredential, to vc.WithKnownContexts through vp.WithVCValidation", err)
	}
	return fmt.Errorf("%w; if you trust what it defines, pass the @context as signed to vp.WithKnownContexts", err)
}

// verifyCompactedForm refuses a presentation whose JSON, for a property in
// vpCompactedForm, does not say what its signed meaning says. The raw data is
// never mutated.
func (e *JSONPresentation) verifyCompactedForm(limits processor.JSONLDLimits) error {
	body, err := (*jsonmap.JSONMap)(&e.presentationData).ToMap()
	if err != nil {
		return fmt.Errorf("compact form check: serialize body: %w", err)
	}
	delete(body, "proof")
	return compactform.Check(body, vpCompactedForm, limits)
}

// checkChallengeAndDomain enforces WithExpectedChallenge / WithExpectedDomain
// on the proofs VerifyProof just validated (jsonmap.VerifiedProofs): every
// checked proof (or only the WithProofVerificationMethod one) must carry the
// expected values.
//
// It runs after signature verification. ecdsa-rdfc-2019,
// EcdsaSecp256k1Signature2019 and JsonWebSignature2020 proofs sign their
// challenge and domain. A JwtProof2020 proof signs neither proof member: its
// JWT carries them as nonce and aud (VCDM 1.1 §6.3.1 maps aud; did-jwt-vc
// reads nonce as the challenge), and those are read in their place. That JWT
// is held to the aud rule of every JWT presentation (checkAudience), so a
// present aud fails without WithExpectedDomain. A legacy
// hex signature covers the document alone, and so does a JsonWebSignature2020
// proof that WithLegacyDocuments checks as v1.8.0 to v1.15.1 made it, so on
// such a proof these values are not bound to the signer and prove nothing
// about who the presentation was made for.
func (e *JSONPresentation) checkChallengeAndDomain(options *presentationOptions) error {
	proofs, err := (*jsonmap.JSONMap)(&e.presentationData).VerifiedProofs(options.proofVerificationMethod)
	if err != nil {
		return err
	}
	for _, p := range proofs {
		if p.Type == jsonmap.JwtProof2020 {
			if err := checkJwtProofClaims(p, options); err != nil {
				return err
			}
			continue
		}
		if options.expectedChallenge != "" && p.Challenge != options.expectedChallenge {
			return fmt.Errorf("proof (%q): challenge %q does not match expected %q: %w", errtext.Clip(p.VerificationMethod), errtext.Clip(p.Challenge), options.expectedChallenge, ErrChallengeMismatch)
		}
		if options.expectedDomain != "" && !domainContains(p.Domain, options.expectedDomain) {
			return fmt.Errorf("proof (%q): domain %q does not match expected %q: %w", errtext.Clip(p.VerificationMethod), errtext.Clip(fmt.Sprint(p.Domain)), options.expectedDomain, ErrDomainMismatch)
		}
	}
	return nil
}

// domainContains reports whether the proof's domain covers expected. Data
// Integrity § 2.1 allows domain to be a single string or a set, so a
// presentation bound to several relying parties satisfies any one of them.
func domainContains(domain dto.StringOrStrings, expected string) bool {
	for _, d := range domain {
		if d == expected {
			return true
		}
	}
	return false
}

// checkJwtProofClaims holds a JwtProof2020 proof's JWT to the presentation
// rules for its signed nonce and aud: the expected challenge and domain.
// VerifyProof has verified this JWT, so its payload is read without a second
// signature check; its exp and nbf are checked by jwtproof.CheckTimes.
func checkJwtProofClaims(p dto.Proof, options *presentationOptions) error {
	claims, err := jwtproof.Claims(p)
	if err == nil {
		err = checkChallengeAndDomain(claims, options)
	}
	if err != nil {
		return fmt.Errorf("JwtProof2020 proof: %w", err)
	}
	return nil
}
