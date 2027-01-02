package jsonmap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/crypto"
	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/common/util"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didmemo"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtbind"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/legacyctx"
	"github.com/pilacorp/go-credential-sdk/credential/internal/nquads"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// JSONMap represents a JSON object as a map. Its functions sign it as it is, also when
// Verify in vc and vp would refuse the values its statements give one object, or a
// document it embeds that leads back to it.
type JSONMap map[string]interface{}

const (
	proofField string = "proof"

	JwtProof2020                string = jwtproof.ProofType
	EcdsaSecp256k1Signature2019 string = "EcdsaSecp256k1Signature2019"
	DataIntegrityProof          string = "DataIntegrityProof"
	ECDSARDFC2019               string = "ecdsa-rdfc-2019"

	// MultibaseBase58BTCPrefix is base58btc's multibase code, and the
	// discriminator against legacy hex proofValues (whose alphabet has no "z").
	MultibaseBase58BTCPrefix string = "z"
)

// ToJSON serializes the JSONMap to JSON.
func (m *JSONMap) ToJSON() ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("JSONMap is nil")
	}

	data, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSONMap: %w", err)
	}

	var temp JSONMap
	if err := json.Unmarshal(data, &temp); err != nil {
		return nil, fmt.Errorf("failed to validate serialization: %w", err)
	}
	return data, nil
}

func (m *JSONMap) ToMap() (map[string]interface{}, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSONMap: %w", err)
	}

	var data map[string]interface{}
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, fmt.Errorf("failed to unmarshal JSONMap: %w", err)
	}

	return data, nil
}

// LegacyHexCanonicalize returns the digest hex proofs from SDK <= v1.10.0 signed:
// SHA-256 of the canonicalized body with the proof removed. It does not cover
// any proof option (challenge, domain, created, ...), so it must only be used
// to verify those proofs, never to issue new ones — ecdsaHashData is the Data
// Integrity replacement.
// Undefined terms are an error: they were never signed. opts carries the loader
// of the contexts this SDK does not bundle.
func (m *JSONMap) LegacyHexCanonicalize(opts ...processor.JSONLDOptions) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("jsonmap: JSONMap is nil")
	}
	jsonld, err := ldproc.PinOptions(opts...)
	if err != nil {
		return nil, err
	}
	form, err := m.legacyHexForm(jsonld, false)
	if err != nil {
		return nil, err
	}
	return processor.ComputeDigest(form)
}

// legacyHexForm returns the bytes LegacyHexCanonicalize hashes; lossy picks the
// canonical form SDK v1.15.1 and earlier hashed (proofVerifyConfig.lossyLegacyHex).
func (m *JSONMap) legacyHexForm(jsonld processor.JSONLDOptions, lossy bool) ([]byte, error) {
	mCopy := make(JSONMap)
	for k, v := range *m {
		if k != proofField {
			mCopy[k] = v
		}
	}

	encoded, err := json.Marshal(mCopy)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSONMap copy: %w", err)
	}

	var doc map[string]interface{}
	if err := json.Unmarshal(encoded, &doc); err != nil {
		return nil, fmt.Errorf("failed to unmarshal JSONMap copy: %w", err)
	}

	canonicalize := processor.CanonicalizeDocumentLossless
	if lossy {
		canonicalize = ldproc.LegacyCanonicalizeDocument
	}
	canonicalDoc, err := canonicalize(doc, jsonld)
	if err != nil {
		return nil, fmt.Errorf("failed to canonicalize document: %w", err)
	}
	// The digest of nothing would be one value every such document shares, so
	// one signature would fit them all.
	if len(canonicalDoc) == 0 {
		return nil, nquads.ErrEmpty
	}

	return canonicalDoc, nil
}

// HasMultibaseProof reports whether the first proof carries a multibase
// proofValue (base58btc "z" or base64url "u"), i.e. a Data Integrity proof
// rather than a legacy hex one. A suite that signs in jws has no proofValue,
// and an @context can leave one beside it unsigned, so there it says nothing.
func (m *JSONMap) HasMultibaseProof() bool {
	proof, ok := m.getFirstProof().(map[string]interface{})
	if !ok {
		return false
	}
	if proofType, _ := proof["type"].(string); signatureField(proofType) != "proofValue" {
		return false
	}
	pv, _ := proof["proofValue"].(string)
	return strings.HasPrefix(pv, MultibaseBase58BTCPrefix) || strings.HasPrefix(pv, "u")
}

// CanonicalizeFull canonicalizes the full JSONMap, including the proof field,
// with the legacy canonicalizer and returns its SHA-256 digest. Unlike
// LegacyHexCanonicalize, nothing is excluded. A document that yields no
// N-Quads is an error. opts carries the loader of the contexts this SDK does
// not bundle.
func (m *JSONMap) CanonicalizeFull(opts ...processor.JSONLDOptions) ([]byte, error) {
	encoded, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSONMap: %w", err)
	}

	var doc map[string]interface{}
	if err := json.Unmarshal(encoded, &doc); err != nil {
		return nil, fmt.Errorf("failed to unmarshal JSONMap: %w", err)
	}

	canonicalDoc, err := processor.CanonicalizeDocument(doc, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to canonicalize document: %w", err)
	}
	// The digest of nothing would be one value shared by every such document.
	if len(canonicalDoc) == 0 {
		return nil, nquads.ErrEmpty
	}

	return processor.ComputeDigest(canonicalDoc)
}

// ProofOpt configures proof creation. A nil option is refused with
// jose.ErrInvalidArgument.
type ProofOpt func(*proofOptions)

type proofOptions struct {
	vmPub     *ecdsa.PublicKey
	challenge string
	domain    string

	contextLoader processor.ContextLoaderFunc
	// jsonld is contextLoader pinned for the one signature being made.
	jsonld processor.JSONLDOptions
}

// cache returns a digest cache for one signature.
func (o *proofOptions) cache() *digestCache { return &digestCache{jsonld: o.jsonld} }

// WithContextLoader gives signing the @context documents this SDK does not
// bundle. Without it a document that names one is not signed.
func WithContextLoader(load processor.ContextLoaderFunc) ProofOpt {
	return func(o *proofOptions) { o.contextLoader = load }
}

// WithVMPublicKey verifies the fresh signature against the key the verification
// method publishes. Omit it to skip the check.
func WithVMPublicKey(pub *ecdsa.PublicKey) ProofOpt {
	return func(o *proofOptions) { o.vmPub = pub }
}

// WithChallenge sets proof.challenge — the verifier-issued nonce a presentation
// binds to so it cannot be replayed. It is part of the signed proof
// configuration (VC DI ECDSA 1.0 §3.2.5).
func WithChallenge(challenge string) ProofOpt {
	return func(o *proofOptions) { o.challenge = challenge }
}

// WithDomain sets proof.domain — the relying party a presentation is intended
// for. Signed alongside challenge.
func WithDomain(domain string) ProofOpt {
	return func(o *proofOptions) { o.domain = domain }
}

// domainValue renders the domain option as the proof value: absent when empty,
// a single string otherwise.
func domainValue(domain string) dto.StringOrStrings {
	if domain == "" {
		return nil
	}
	return dto.StringOrStrings{domain}
}

// newProofOptions applies opts. A key passed with WithVMPublicKey is read for
// its curve and point, so one without them is refused here, before the
// document is touched or anything is signed.
func newProofOptions(opts ...ProofOpt) (*proofOptions, error) {
	if err := optrules.RefuseNil(opts); err != nil {
		return nil, fmt.Errorf("jsonmap: %w", err)
	}
	o := &proofOptions{}
	for _, opt := range opts {
		opt(o)
	}
	if o.vmPub != nil && !eckey.IsPoint(o.vmPub) {
		return nil, fmt.Errorf("jsonmap: the key passed with WithVMPublicKey: %w", eckey.ErrNotPoint)
	}
	o.jsonld = processor.JSONLDOptions{ContextLoader: o.contextLoader}.Pinned()
	return o, nil
}

// AddECDSAProof adds an ECDSA proof to the JSONMap. verificationMethod must
// be a full DID URL (caller's responsibility to resolve/normalize).
func (m *JSONMap) AddECDSAProof(signerProvider signer.SignerProvider, verificationMethod, proofPurpose string, opts ...ProofOpt) (err error) {
	if m == nil || *m == nil {
		return fmt.Errorf("jsonmap: JSONMap is nil")
	}
	if signerProvider == nil {
		return fmt.Errorf("jsonmap: signer provider cannot be nil")
	}
	if verificationMethod == "" {
		return fmt.Errorf("jsonmap: verification method is required")
	}
	if proofPurpose == "" {
		return fmt.Errorf("jsonmap: proof purpose is required")
	}
	options, err := newProofOptions(opts...)
	if err != nil {
		return err
	}

	// The document is only mutated on the way to a signature; a failure must
	// leave the caller's document exactly as it was. The same guard
	// AddEcdsaSecp256k1Proof uses.
	restoreContext := m.contextSnapshot()
	defer func() {
		if err != nil {
			restoreContext()
		}
	}()

	// The proof config is canonicalized against the document's @context, which
	// must define the Data Integrity terms (VC 1.1 contexts don't).
	m.ensureDataIntegrityContext()

	proof := &dto.Proof{
		Type:               DataIntegrityProof,
		Created:            time.Now().UTC().Format(time.RFC3339),
		VerificationMethod: verificationMethod,
		ProofPurpose:       proofPurpose,
		Cryptosuite:        ECDSARDFC2019,
		Challenge:          options.challenge,
		Domain:             domainValue(options.domain),
	}

	hashData, err := m.ecdsaHashData(proof, options.cache())
	if err != nil {
		return fmt.Errorf("jsonmap: failed to build hash data: %w", err)
	}
	// Section 3.2.6 signs hashData with ECDSA/SHA-256; hashing explicitly here
	// matches SignerProvider's 32-byte input.
	signDigest := sha256.Sum256(hashData)

	signature, err := signerProvider.Sign(signDigest[:])
	if err != nil {
		return fmt.Errorf("jsonmap: failed to sign digest: %w", err)
	}
	// ecdsa-rdfc-2019 is a VC 2.0 Data Integrity cryptosuite defined for P-256
	// and P-384. This SDK implements the P-256 profile only (SHA-256, 64-byte
	// r||s); P-384 (SHA-384, 96-byte r||s) is NOT supported yet. Wiring it means
	// hashing with SHA-384 here and in ecdsaHashData, accepting 96-byte
	// signatures, and teaching VMKeyKind/VerifyECDSA the curve. secp256k1 has no
	// Data Integrity cryptosuite at all; it signs under
	// EcdsaSecp256k1Signature2019 instead.
	//
	// AddProofByProvider routes on the key kind (SigningSuiteForKey), so neither
	// a secp256k1 nor a P-384 signer arrives here through that path. This
	// function is exported and called directly as well — examples/interop does —
	// so the length check is what stands between a misrouted signer and a proof
	// bound to a key the verifier will not accept. 65 bytes (r||s||v) means a
	// go-ethereum secp256k1 signer; 96 means P-384; anything else is not an
	// ECDSA signature at all. Reject rather than trim.
	if l := len(signature); l != 64 {
		return fmt.Errorf("jsonmap: ecdsa-rdfc-2019 expects a 64-byte P-256 signature (r||s) but the signer returned %d bytes; the signer does not match the verification method — pin the right VM with WithVerificationMethodKey", l)
	}
	signature = signer.LowSSignature(elliptic.P256(), signature)
	// Catch a signer bound to the wrong VM here, not at the verifier.
	if vmPub := options.vmPub; vmPub != nil {
		if !crypto.VerifyECDSA(vmPub, signDigest[:], signature) {
			return fmt.Errorf("jsonmap: the signature does not verify against verification method %q; the signer does not hold that key", errtext.Clip(verificationMethod))
		}
	}
	// Section 3.2.1 step 6: proofValue is multibase base58btc over r||s.
	proof.ProofValue = verificationmethod.EncodeMultibaseKey(signature)
	m.appendProof(*proof)

	return nil
}

// AddCustomProof attaches a proof signed outside the SDK, with a high-S ECDSA
// signature folded to low-S (lowSProof), but for an ecdsa-sd-2023 base signature.
// A member given in proof.Extra under the name of a typed field is read as that
// field. A proof without a type, or with one that is not a string, is refused, and
// so is one whose created or expires VerifyProof would refuse.
func (m *JSONMap) AddCustomProof(proof *dto.Proof) error {
	if m == nil || *m == nil {
		return fmt.Errorf("JSONMap is nil")
	}
	if proof == nil {
		return fmt.Errorf("proof is nil")
	}
	given := diproof.Normalize(*proof)
	if err := checkProofType(given); err != nil {
		return err
	}
	if err := diproof.CheckDates(given.Type, given.ToMap()); err != nil {
		return err
	}
	m.appendProof(lowSProof(given))

	return nil
}

// checkProofType refuses a normalized proof without a type, or with one that is
// not a string.
func checkProofType(given dto.Proof) error {
	if given.Type != "" {
		return nil
	}
	if t := given.Extra["type"]; t != nil && t != "" {
		return fmt.Errorf("proof type must be a string, such as %q", DataIntegrityProof)
	}
	return fmt.Errorf("proof has no type: set Type and the members it needs; Signature is for a JWT only")
}

// VerifyDetachedProof verifies one proof against the document as it stands,
// before that proof is attached. It is what lets AddCustomProof check the proof
// a caller hands it: a proof signed over the wrong digest, or by a key the
// verification method does not name, fails where it is added instead of at
// whoever receives the credential.
//
// It costs one DID resolution and one canonicalization. Verifying after
// attaching would instead re-check every proof already on the document — one
// resolution each — and fail on another issuer's broken proof, which is not
// this caller's business.
//
// Only ecdsa-rdfc-2019 is checked, because that is the suite the external
// signing flow produces (GetSigningInput → CreateProofSigning → sign →
// AddCustomProof): its hashData is the document body plus the proof
// configuration, both of which can be rebuilt without the proof being present.
// The other suites bind to something the document does not carry yet — the
// secp256k1 suite adds its own @context before signing, JwtProof2020 reads the
// attached proof — so checking them here would compare against bytes nobody
// signed. Those are refused rather than checked wrongly.
//
// Like VerifyProof, it does not check proof.expires; vc and vp AddCustomProof
// do, with the caller's leeway.
//
// The document is not modified, whatever the outcome.
func (m *JSONMap) VerifyDetachedProof(resolver verificationmethod.ResolverProvider, proof *dto.Proof, opts ...ProofVerifyOpt) error {
	if m == nil {
		return fmt.Errorf("jsonmap: JSONMap is nil")
	}
	if proof == nil {
		return fmt.Errorf("jsonmap: proof is nil")
	}
	if resolver == nil {
		return fmt.Errorf("jsonmap: document resolver is required")
	}
	cfg, err := proofVerifyConfigFrom(opts)
	if err != nil {
		return err
	}
	given := diproof.Normalize(*proof)
	proof = &given
	if err := checkProofType(given); err != nil {
		return fmt.Errorf("jsonmap: %w", err)
	}
	if err := checkRawProof(proof.Type, proof.ToMap()); err != nil {
		return fmt.Errorf("jsonmap: proof (%q): %w", errtext.Clip(proof.VerificationMethod), err)
	}

	if proof.Type != DataIntegrityProof || proof.Cryptosuite != ECDSARDFC2019 {
		suite := proof.Type
		if proof.Cryptosuite != "" {
			suite += "/" + proof.Cryptosuite
		}
		return fmt.Errorf(
			"jsonmap: a %q proof cannot be checked before it is attached; only %s/%s can — attach it without WithVerifyProof and call Verify instead",
			errtext.Clip(suite), DataIntegrityProof, ECDSARDFC2019)
	}

	ok, err := m.verifyOneProof(resolver, proof, cfg, &digestCache{jsonld: cfg.jsonld, lossyLegacyHex: cfg.lossyLegacyHex, legacyForm: cfg.legacyForm}, nil)
	if err != nil {
		return fmt.Errorf("jsonmap: proof (%q): %w", errtext.Clip(proof.VerificationMethod), err)
	}
	if !ok {
		return fmt.Errorf(
			"jsonmap: the proof does not verify against verification method %q; it was signed by another key or over data other than this document",
			errtext.Clip(proof.VerificationMethod))
	}

	return nil
}

// VerifyProof verifies the JSONMap's proof(s). Once a signature holds, it
// judges the key at the time of verifying, as
// verificationmethod.VerificationMethodEntry.RequireUsableToVerify does: it
// rejects a proof whose VM is expired, or revoked at or before now, unless the
// rule passed with WithAcceptKey says otherwise; a time the proof states
// (proof.created, a JWT's iat) is not used. It also rejects a proof whose VM is
// missing from the relationship array for the proof's purpose
// (proof.proofPurpose; for a JwtProof2020 proof, assertionMethod on a credential
// and authentication on a presentation, see WithDocumentKind).
//
// When targetVM is empty, every proof in the set must verify (W3C proof set,
// AND semantics). When targetVM is a verification method URL, only the proof
// bound to that VM is verified (the others are ignored); an error is returned
// if no proof uses targetVM.
//
// resolver is required; callers must construct it (e.g. via
// verificationmethod.NewHTTPResolver(baseURL)) before invoking VerifyProof.
//
// It does not compare the DID of a proof's verificationMethod with the
// document's issuer or holder, except for a JwtProof2020 proof: vc Verify
// compares the issuer, and vp Verify the holder under WithRequireHolderMatch. A
// JwtProof2020 presentation that names no holder passes with the key of the DID
// in its JWT's kid.
//
// A Data Integrity proof's expires and a JwtProof2020 JWT's exp, nbf and aud
// are not checked here, since they depend on the verifier's leeway and
// identity and on the document kind: vc Verify, vp Verify and the status list
// check them. A direct caller checks them itself. Nor are proof.challenge and
// proof.domain compared: a direct caller that compares them passes
// WithCheckSignedChallenge, since two old proof forms do not sign them. A
// JwtProof2020 proof never signs these two members, whatever they say: compare
// the nonce and aud of its JWT instead. A proof over the RDF does not cover
// @context either, and checking one loads the contexts the document names:
// before calling this, a direct caller runs the context validation of VC Data
// Integrity 1.0 §4.6 (processor.ValidateContext) on every @context in the
// document, as they do.
func (m *JSONMap) VerifyProof(resolver verificationmethod.ResolverProvider, targetVM string, opts ...ProofVerifyOpt) (bool, error) {
	if m == nil {
		return false, fmt.Errorf("JSONMap is nil")
	}
	if resolver == nil {
		return false, fmt.Errorf("document resolver is required")
	}
	cfg, err := proofVerifyConfigFrom(opts)
	if err != nil {
		return false, err
	}
	if err := m.CheckProofCount(cfg.maxProofs); err != nil {
		return false, err
	}

	proofs, err := m.Proofs()
	if err != nil {
		return false, fmt.Errorf("failed to parse proof: %w", err)
	}
	if len(proofs) == 0 {
		return false, fmt.Errorf("credential has no proof")
	}
	raw := m.rawProofList()
	cache := &digestCache{jsonld: cfg.jsonld, lossyLegacyHex: cfg.lossyLegacyHex, legacyForm: cfg.legacyForm}

	// Verify a single, caller-selected proof.
	if targetVM != "" {
		i, found := diproof.ProofFor(proofs, targetVM)
		if !found {
			return false, fmt.Errorf("no proof found for verification method %q", targetVM)
		}
		if err := checkRawProof(proofs[i].Type, raw[i]); err != nil {
			return false, fmt.Errorf("proof (%q): %w", errtext.Clip(targetVM), err)
		}
		ok, err := m.verifyOneProof(resolver, &proofs[i], cfg, cache, signerkey.NewKeyBudget())
		if err != nil {
			return false, fmt.Errorf("proof (%q): %w", errtext.Clip(targetVM), err)
		}
		return ok, nil
	}

	// W3C proof set: every proof must verify, each against its own
	// verification method. The body is the same for all proofs, so the
	// document digest is computed once per distinct canonical form and reused.
	return m.verifyProofSet(resolver, proofs, cfg, raw, cache)
}

// verifyProofSet verifies every proof in proofs against the JSONMap, using
// cache for canonicalization and resolving each DID once. Tests call this
// directly with their own cache so they can inspect cache.misses in parallel.
func (m *JSONMap) verifyProofSet(resolver verificationmethod.ResolverProvider, proofs []dto.Proof, cfg proofVerifyConfig, raw []interface{}, cache *digestCache) (bool, error) {
	// Every proof's own members before any DID is resolved, so a malformed last
	// proof costs no request for the ones before it.
	for i := range proofs {
		if err := checkRawProof(proofs[i].Type, raw[i]); err != nil {
			return false, fmt.Errorf("proof %d (%q): %w", i, errtext.Clip(proofs[i].VerificationMethod), err)
		}
	}
	// One answer per DID for the proof set (didmemo; the presentation's Table
	// when the set is verified inside one), and one budget of unnamed-key
	// tries: JwtProof2020 proofs without kid signed by different keys of one
	// DID each search its keys.
	resolver = didmemo.New(resolver)
	keys := signerkey.NewKeyBudget()
	for i := range proofs {
		ok, err := m.verifyOneProof(resolver, &proofs[i], cfg, cache, keys)
		if err != nil {
			return false, fmt.Errorf("proof %d (%q): %w", i, errtext.Clip(proofs[i].VerificationMethod), err)
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// verifyOneProof verifies a single proof against the DID document resolved from
// that proof's own verification method. cache shares canonicalization results
// across the proofs of one call and carries its JSONLDOptions. keys is the budget of key tries for a
// JwtProof2020 JWT that names no key (signerkey.KeyBudget); nil is a budget
// for this proof alone.
func (m *JSONMap) verifyOneProof(resolver verificationmethod.ResolverProvider, proof *dto.Proof, cfg proofVerifyConfig, cache *digestCache, keys *signerkey.KeyBudget) (bool, error) {
	if err := proofPurposeDisagrees(proof, cfg.expectedPurpose); err != nil {
		return false, err
	}
	// A JwtProof2020 proof names its signer in its signed JWT (iss, or the
	// vc.issuer or vp.holder when there is no iss, or the kid of a presentation
	// that has neither), not in verificationMethod,
	// and is checked by the rules every JWT route shares. proof.created is not
	// read: no standard defines it for JwtProof2020. cfg.signedChallenge asks
	// nothing more of it: the JWT signs its nonce and aud.
	if proof.Type == JwtProof2020 {
		return m.verifyJWTProof(resolver, proof, cfg, keys)
	}
	signerDID, err := m.didForProof(proof)
	if err != nil {
		return false, err
	}
	doc, err := resolver.ResolveDocument(context.Background(), signerDID)
	if err != nil {
		return false, fmt.Errorf("failed to resolve DID document for %q: %w", errtext.Clip(signerDID), err)
	}
	// The key is taken from doc, so the document is tied to the DID the proof
	// names here.
	if err := verificationmethod.RequireDocumentOf(doc, signerDID); err != nil {
		return false, err
	}
	// Looked up once, for every suite: the key that checks the signature is the
	// key judged below.
	vm, err := doc.MethodFor(proof.ProofPurpose, proof.VerificationMethod)
	if err != nil {
		return false, fmt.Errorf("failed to resolve verification method: %w", err)
	}
	if err := verificationmethod.RequireController(doc, vm); err != nil {
		return false, err
	}

	covers, err := m.verifyAsReceived(vm, proof, cache)
	if err != nil || covers == coversNothing {
		return false, err
	}
	// A good signature is not a licence.
	if err := signerkey.RequireAllowedKey(doc, vm, proof.ProofPurpose, cfg.acceptKey); err != nil {
		return false, err
	}
	if cfg.signedChallenge && covers != coversOptions {
		return false, ErrChallengeUnsigned
	}
	// An older SDK's form can lack a statement and anyone can add a proof over it, so
	// the standard form, the same for every proof, is stored in its place.
	if cfg.signed != nil && (*cfg.signed == nil || !cache.hashedOld) {
		*cfg.signed = cache.hashed
	}
	return true, nil
}

// verifyAsReceived checks proof's signature over every member the proof has. The
// configuration to hash is the whole proof without proofValue (VC DI ECDSA 1.0
// §3.2.2 step 2, §3.5.9 step 1), so a "" its signer wrote is signed, and one
// that somebody added later is not.
//
// SDK v1.15.1 and earlier read such a "" as absent and accept the later one.
// With legacyForm a proof that has one is therefore checked again without it.
// No form of an older SDK holds a "", so the first check is over the standard
// form alone.
func (m *JSONMap) verifyAsReceived(vm *verificationmethod.VerificationMethodEntry, proof *dto.Proof, cache *digestCache) (coverage, error) {
	without, had := diproof.WithoutEmptyMembers(*proof)
	if !had || !cache.legacyForm {
		return m.verifySignature(vm, proof, cache)
	}
	covers, err := cache.standardOnly(func() (coverage, error) { return m.verifySignature(vm, proof, cache) })
	if err == nil && covers != coversNothing {
		return covers, nil
	}
	return m.verifySignature(vm, &without, cache)
}

// coverage is what a proof's signature covers, once it holds.
type coverage int

const (
	// coversNothing is a signature that does not hold.
	coversNothing coverage = iota
	// coversDocument is a signature over the document alone. Whoever holds the
	// document can rewrite every other member of the proof, challenge and domain
	// included.
	coversDocument
	// coversOptions is a signature over the document and the proof options.
	coversOptions
)

// when is c for a signature that holds, coversNothing for one that does not. It
// takes the result of a suite's check as it is.
func (c coverage) when(ok bool, err error) (coverage, error) {
	if err != nil || !ok {
		return coversNothing, err
	}
	return c, nil
}

// verifySignature checks proof's signature by its suite, with the key of vm, and
// says what that signature covers: each case below states it for its suite, and
// nothing else in the SDK does. Whether the key may still be used, and whether
// that coverage is enough, is left to verifyOneProof, for every suite at once.
func (m *JSONMap) verifySignature(vm *verificationmethod.VerificationMethodEntry, proof *dto.Proof, cache *digestCache) (coverage, error) {
	switch {
	// One type, one verifier. A second branch used to sit here for an in-house
	// shape that shared this type name but carried a hex proofValue, and it read
	// the public key out of proof.verificationMethod instead of out of doc — so
	// a proof that brought its own key verified against that key, and dropping
	// jws from a credential signed with this suite was enough to reach it (#89).
	// authen-service issued that shape between 2025-07-18 and 2025-08-14, before
	// it moved onto this SDK; those documents are rejected now, deliberately,
	// because a key taken from the proof cannot tell them apart from a forgery.
	case proof.Type == EcdsaSecp256k1Signature2019:
		return coversOptions.when(cache.orLegacyForm(func(c *digestCache) (bool, error) { return m.verifyEcdsaSecp256k1Proof(vm, proof, c) }))

	case proof.Type == DataIntegrityProof && proof.Cryptosuite == ECDSARDFC2019:
		// A hex proofValue has its own old form (proofVerifyConfig.lossyLegacyHex).
		if !strings.HasPrefix(proof.ProofValue, MultibaseBase58BTCPrefix) {
			return coversDocument.when(m.verifyDataIntegrityProof(vm, proof, cache))
		}
		return coversOptions.when(cache.orLegacyForm(func(c *digestCache) (bool, error) { return m.verifyDataIntegrityProof(vm, proof, c) }))

	case proof.Type == DataIntegrityProof && proof.Cryptosuite == ECDSASD2023:
		return coversOptions.when(m.verifyECDSASDProof(vm, proof, cache))

	case proof.Type == JsonWebSignature2020:
		// The legacy check runs only when the standard one did not hold.
		covers := coversOptions
		ok, err := cache.orLegacy(
			func(c *digestCache) (bool, error) { return m.verifyJWSProof(vm, proof, c) },
			func(c *digestCache) (bool, error) {
				covers = coversDocument
				return m.verifyLegacyJWSProof(vm, proof, c)
			})
		return covers.when(ok, err)

	default:
		return coversNothing, fmt.Errorf("unsupported proof type: %q", errtext.Clip(proof.Type))
	}
}

// didForProof returns the DID to resolve for a proof: the DID embedded in the
// proof's own verificationMethod.
//
// It used to fall back to the body's issuer/holder when verificationMethod was
// not a DID URL. That fallback existed for one format — the in-house secp256k1
// shape that put a raw public key there — and it was the step that let the
// forgery in #89 reach a resolvable DID document: the attacker wrote their own
// key into verificationMethod, the victim's DID in issuer still resolved, and
// the document got in. Every suite left requires a DID URL, so a
// verificationMethod that is not one is now an error rather than a reason to
// look somewhere else.
func (m *JSONMap) didForProof(proof *dto.Proof) (string, error) {
	did, err := verificationmethod.DIDFromVerificationMethodURL(proof.VerificationMethod)
	if err != nil {
		return "", fmt.Errorf("proof verificationMethod: %w", err)
	}
	return did, nil
}

// verifyECDSA verifies an ECDSA-signed JSONMap. A "z" prefix selects the
// spec-conformant path, anything else the legacy hex path (secp256k1 proofs
// issued by SDK <= v1.10.0, which also carry cryptosuite ecdsa-rdfc-2019).
func (m *JSONMap) verifyECDSA(pub *ecdsa.PublicKey, proof *dto.Proof, cache *digestCache) (bool, error) {
	if strings.HasPrefix(proof.ProofValue, MultibaseBase58BTCPrefix) {
		// Only the P-256 profile of ecdsa-rdfc-2019 is implemented; reject
		// other curves up front so a P-384 key gets a clear error, not a
		// length mismatch.
		if pub.Curve != elliptic.P256() {
			return false, fmt.Errorf(
				"ecdsa-rdfc-2019: verification method %q uses curve %q, but this SDK supports P-256 only",
				errtext.Clip(proof.VerificationMethod), pub.Curve.Params().Name)
		}
		return m.verifyECDSASpecConformant(pub, proof, cache)
	}

	// Legacy hex proofs (SDK <= v1.10.0) sign the body only (coversDocument).

	// Under lossyLegacyHex a proof that does not verify over the standard
	// form is checked again over the lossy one. The standard form goes first:
	// the lossy one refuses documents the standard one takes
	// (ldproc.LegacyMaxValues), and the option only adds a way to pass.
	ok, err := m.verifyLegacyHex(pub, proof, cache, false)
	if ok || !cache.checksLossyHex() {
		return ok, err
	}
	lok, lerr := m.verifyLegacyHex(pub, proof, cache, true)
	return eitherCheck(ok, err, lok, lerr)
}

// verifyLegacyHex checks a legacy hex proof against the digest of the standard
// canonical form, or of the lossy one when lossy is set.
func (m *JSONMap) verifyLegacyHex(pub *ecdsa.PublicKey, proof *dto.Proof, cache *digestCache, lossy bool) (bool, error) {
	doc, err := cache.legacyHexDigest(m, lossy)
	if err != nil {
		return false, fmt.Errorf("failed to canonicalize JSONMap: %w", err)
	}
	return crypto.ECDSAVerifySignature(pub, proof.ProofValue, doc)
}

// ===== ecdsa-rdfc-2019 (Data Integrity ECDSA Cryptosuites v1.0, section 3.2) =====

// signatureField names the proof property that carries the signature for a
// proof type, and so the one property the proof configuration leaves out.
func signatureField(proofType string) string {
	if proofType == EcdsaSecp256k1Signature2019 || proofType == JsonWebSignature2020 {
		return "jws"
	}

	return "proofValue"
}

// ecdsaProofConfig builds the proof configuration of section 3.2.5: a copy of
// the whole proof object with proofValue removed, plus the document's
// @context (VC DI ECDSA v1.0 §3.2.5 step 4, §3.6.4 step 4). Verify takes the
// proof without proofValue in §3.2.2 step 2 (ecdsa-rdfc-2019) and hashes the
// proof options in §3.5.9 step 1 (ecdsa-sd-2023).
// No property is filtered here — every option the signer put on the proof,
// including ones this SDK does not model, is part of the hash; the document's
// @context decides which terms are meaningful.
func (m *JSONMap) ecdsaProofConfig(proof *dto.Proof) (map[string]interface{}, error) {
	if proof == nil {
		return nil, fmt.Errorf("proof is nil")
	}

	ctx, ok := (*m)["@context"]
	if !ok || ctx == nil {
		return nil, fmt.Errorf("document is missing the @context needed to canonicalize the proof configuration")
	}

	cfg := JSONMap(proof.ToMap())
	// The signature cannot cover itself, so the field holding it comes out —
	// and only that field. Which one it is depends on the suite: Data
	// Integrity signs into proofValue (§ 3.2.5), EcdsaSecp256k1Signature2019
	// into jws. Dropping the other suite's field too would leave a slot in the
	// proof that no signature covers.
	delete(cfg, signatureField(proof.Type))
	// Proof Configuration (ecdsa-rdfc-2019), step 4: set the proof
	// configuration's @context to the unsecured document's, whatever the proof
	// itself carries.
	cfg["@context"] = ctx

	// Round-trip through JSON: normalizes @context to plain JSON types and
	// copies it, leaving the document's own untouched.
	out, err := cfg.ToMap()
	if err != nil {
		return nil, fmt.Errorf("failed to normalize proof configuration: %w", err)
	}

	return out, nil
}

// concatHashData joins the two section 3.2.4 digests into the 64-byte hashData
// of step 3: the proof configuration first, then the transformed document.
// Swapping the order still round-trips against this SDK but breaks every other
// implementation, so the order lives in one place.
func concatHashData(proofConfigHash, transformedDocumentHash [sha256.Size]byte) []byte {
	hashData := make([]byte, 0, len(proofConfigHash)+len(transformedDocumentHash))
	hashData = append(hashData, proofConfigHash[:]...)
	hashData = append(hashData, transformedDocumentHash[:]...)

	return hashData
}

// ecdsaHashData builds the 64-byte hashData of section 3.2.4,
// proofConfigHash || transformedDocumentHash, for both signing and verifying.
// The DocumentDigest is fetched from, or stored in, cache.
func (m *JSONMap) ecdsaHashData(proof *dto.Proof, cache *digestCache) ([]byte, error) {
	docHash, err := cache.documentDigest(m)
	if err != nil {
		return nil, fmt.Errorf("failed to hash document: %w", err)
	}
	if cache.oldForm {
		return m.legacyProofHashData(docHash, proof, cache.jsonld)
	}
	return m.proofHashData(docHash, proof, cache.jsonld)
}

// legacyProofHashData is proofHashData over the proof configuration's
// canonical form of SDK v1.11.0 to v1.15.1 (diproof.LegacyCanonicalConfig),
// with the same members check. It only checks proofs those releases signed;
// nothing signs with it.
func (m *JSONMap) legacyProofHashData(docHash []byte, proof *dto.Proof, jsonld processor.JSONLDOptions) ([]byte, error) {
	cfg, err := m.ecdsaProofConfig(proof)
	if err != nil {
		return nil, fmt.Errorf("failed to build proof configuration: %w", err)
	}
	cfgCanonical, err := diproof.LegacyCanonicalConfig(cfg, jsonld)
	if err != nil {
		return nil, fmt.Errorf("failed to canonicalize proof configuration: %w", err)
	}
	var docHash32 [sha256.Size]byte
	copy(docHash32[:], docHash)
	return concatHashData(sha256.Sum256(cfgCanonical), docHash32), nil
}

// ecdsaRDFCMaxSignature is the longest ecdsa-rdfc-2019 signature, r||s on
// P-384; the suite also signs on P-256, 64 bytes.
const ecdsaRDFCMaxSignature = 96

// verifyECDSASpecConformant verifies a multibase base58btc proofValue,
// rebuilding hashData exactly as the signer did.
func (m *JSONMap) verifyECDSASpecConformant(pub *ecdsa.PublicKey, proof *dto.Proof, cache *digestCache) (bool, error) {
	signature, err := verificationmethod.DecodeMultibase(proof.ProofValue, ecdsaRDFCMaxSignature)
	if err != nil {
		return false, fmt.Errorf("failed to decode multibase proofValue: %w", err)
	}

	hashData, err := m.ecdsaHashData(proof, cache)
	if err != nil {
		return false, fmt.Errorf("failed to build hash data: %w", err)
	}
	digest := sha256.Sum256(hashData)

	// Same length rule the signer enforces: 64-byte r||s only.
	if l := len(signature); l != 64 {
		return false, fmt.Errorf("ecdsa-rdfc-2019 proofValue decodes to %d bytes, want 64 (r||s)", l)
	}
	// Same verifier AddECDSAProof uses for its self-check; VerifyECDSA takes
	// the raw bytes, so no hex round trip through ECDSAVerifySignature.
	return crypto.VerifyECDSA(pub, digest[:], signature), nil
}

// verifyJWTProof verifies a JwtProof2020 proof from its signed JWT alone: the
// purpose from the document's kind, whose claim the JWT must carry (jwtbind.Bind),
// the signer from iss (or the signed vc.issuer or vp.holder when there is no
// iss, or the JWT's kid when a presentation has neither), the key from the kid
// (or each key of the signer for the purpose when the JWT names none, as
// did-jwt-vc writes it), through signerkey, the rules every JWT route shares.
// Everything that needs no DID document runs first: the header, the purpose, the
// body binding and proof.verificationMethod. proof.created is not read: no
// standard defines it for JwtProof2020.
func (m *JSONMap) verifyJWTProof(resolver verificationmethod.ResolverProvider, proof *dto.Proof, cfg proofVerifyConfig, keys *signerkey.KeyBudget) (bool, error) {
	// Extract the JWT from THIS proof, not from the document, so proof sets
	// verify each proof against its own JWT.
	jwtStr, _ := proof.Extra["jwt"].(string)
	tok, err := jwtproof.Parse(jwtStr)
	if err != nil {
		return false, err
	}
	purpose, err := m.jwtProofPurpose(cfg)
	if err != nil {
		return false, err
	}
	if err := jwtbind.Bind(*m, tok.Claims, purpose == signerkey.Authentication); err != nil {
		return false, err
	}
	kid, err := jwtProofKid(tok, proof.VerificationMethod)
	if err != nil {
		return false, err
	}

	signed := signerkey.Signed{Format: JwtProof2020, Claims: tok.Claims, Registered: tok.Claims, Header: tok.Header, Purpose: purpose, Kid: kid, Budget: keys, OwnDIDKey: true, AcceptKey: cfg.acceptKey}
	// tok.Verify refuses a key that is not on secp256k1 (jose/jws.Verify
	// matches the key's curve to ES256K), so the method's alg is not compared.
	err = signerkey.Verify(context.Background(), resolver, signed, func(pub *ecdsa.PublicKey, _ string) error {
		return tok.Verify(pub)
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

// jwtProofPurpose is the purpose a JwtProof2020 proof on this document is
// checked under: assertionMethod on a credential, authentication on a
// presentation. The kind comes from the caller (WithDocumentKind), else from
// the document's type, never from the JWT or the expected purpose: either would
// let the signer choose whether it is compared with issuer or with holder. A
// type that names the other kind than the caller, or both, is refused, as on the
// vc+jwt and COSE routes. An expected purpose must name the same relationship.
func (m *JSONMap) jwtProofPurpose(cfg proofVerifyConfig) (signerkey.Purpose, error) {
	purpose := cfg.kind.purpose()
	if cfg.kind != 0 && purpose == signerkey.Unstated {
		return signerkey.Unstated, fmt.Errorf("jsonmap.WithDocumentKind(%d) names no kind; pass jsonmap.Credential or jsonmap.Presentation: %w", cfg.kind, jose.ErrInvalidArgument)
	}
	typed, err := signerkey.FromType("document", *m)
	if err != nil {
		return signerkey.Unstated, err
	}
	switch {
	case purpose == signerkey.Unstated && typed == signerkey.Unstated:
		return signerkey.Unstated, fmt.Errorf("a JwtProof2020 proof is checked against a credential or a presentation, and the document's type names neither; pass jsonmap.WithDocumentKind: %w", jose.ErrMalformed)
	case purpose == signerkey.Unstated:
		purpose = typed
	case typed != signerkey.Unstated && typed != purpose:
		return signerkey.Unstated, fmt.Errorf("the document is read as a %s but its type names a %s: %w", purpose.Kind(), typed.Kind(), jose.ErrMalformed)
	}
	if cfg.expectedPurpose != "" && cfg.expectedPurpose != purpose.String() {
		return signerkey.Unstated, fmt.Errorf("a JwtProof2020 proof on a %s is checked under %s, not the expected proof purpose %q: %w",
			purpose.Kind(), purpose, errtext.Clip(cfg.expectedPurpose), ErrProofPurposeMismatch)
	}
	return purpose, nil
}

// jwtProofKid returns the key id to verify with: the JWT header's kid, which
// is signed, or proof.verificationMethod when the header has none. When both
// are there the unsigned one must name the same key, each read relative to
// iss when it is a "#fragment", as signerkey reads the kid. "" when neither
// names a key.
func jwtProofKid(tok jwtproof.Token, proofVM string) (string, error) {
	kid := tok.Kid()
	if proofVM == "" {
		return kid, nil
	}
	signedKey, err := signerkey.ResolveKid(kid, tok.Claims, true)
	if err != nil {
		return "", err
	}
	namedKey, err := signerkey.ResolveKid(proofVM, tok.Claims, true)
	if err != nil {
		return "", fmt.Errorf("proof.verificationMethod %q is relative and the JWT has no iss: make it the full DID URL of the key (did:...#key) or leave it out: %w",
			errtext.Clip(proofVM), jose.ErrMalformed)
	}
	if kid == "" {
		return proofVM, nil
	}
	if signedKey != namedKey {
		return "", fmt.Errorf("JWT kid %q does not match proof.verificationMethod %q: %w",
			errtext.Clip(kid), errtext.Clip(proofVM), crypto.ErrJwtProofBinding)
	}
	return kid, nil
}

func (m *JSONMap) verifyDataIntegrityProof(vm *verificationmethod.VerificationMethodEntry, proof *dto.Proof, cache *digestCache) (bool, error) {
	pub, err := verificationmethod.ECPubFromVM(vm)
	if err != nil {
		return false, err
	}
	return m.verifyECDSA(pub, proof, cache)
}

// ===== Helpers (internal) =====

func (m *JSONMap) getFirstProof() interface{} {
	if raw, ok := (*m)[proofField]; ok {
		if arr, ok := raw.([]interface{}); ok && len(arr) > 0 {
			return arr[0]
		}
		return raw
	}
	return nil
}

// Proofs parses every proof on the JSONMap (single object or array) into
// dto.Proof, in document order.
func (m *JSONMap) Proofs() ([]dto.Proof, error) {
	if m == nil {
		return nil, fmt.Errorf("JSONMap is nil")
	}
	list := m.rawProofList()
	out := make([]dto.Proof, 0, len(list))
	for _, raw := range list {
		p, err := ParseRawToProof(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// CheckProofCount returns an error wrapping ErrTooManyProofs when the
// document carries more than n proofs; n <= 0 accepts any number. It parses
// no proof, so a caller runs it before costlier steps, as VerifyProof does
// for WithMaxProofs.
func (m *JSONMap) CheckProofCount(n int) error {
	if m == nil || n <= 0 {
		return nil
	}
	if count := len(m.rawProofList()); count > n {
		return fmt.Errorf("%w: the document carries %d and this verifier accepts at most %d; send at most %d, or raise WithMaxProofs", ErrTooManyProofs, count, n, n)
	}
	return nil
}

// rawProofList returns the proof field as a slice of raw proof entries.
func (m *JSONMap) rawProofList() []interface{} { return diproof.RawList((*m)[proofField]) }

// appendProof appends a proof, preserving existing proofs (W3C proof set). A
// lone proof is stored as an object; multiple proofs as an array.
func (m *JSONMap) appendProof(p dto.Proof) {
	list := append(m.rawProofList(), util.SerializeProofs([]dto.Proof{p}))
	if len(list) == 1 {
		(*m)[proofField] = list[0]
	} else {
		(*m)[proofField] = list
	}
}

// ParseRawToProof converts a JSON proof object to a Proof struct. Properties
// the struct has no field for, and a "" under the name of a string field, are
// kept in Proof.Extra so the proof configuration hashed at verification time
// matches what the signer hashed. Delete such a "" from Extra before you sign a
// new proof from the result, or attach one whose signer did not sign it: it is
// hashed and written out like any other member.
func ParseRawToProof(proof interface{}) (dto.Proof, error) {
	if proof == nil {
		return dto.Proof{}, fmt.Errorf("JSONMap has no proof")
	}
	proofMap, ok := proof.(map[string]interface{})
	if !ok {
		return dto.Proof{}, fmt.Errorf("invalid proof format: expected map[string]interface{}, got %T", proof)
	}
	return diproof.FromDocument(proofMap), nil
}

// DIDFromField accepts either a plain string DID or an object form
// `{"id": "did:..."}` (per W3C VC Data Model) and returns the DID when present.
// Shared by the signing and verification paths so both accept the same issuer
// shapes.
func DIDFromField(v interface{}) (string, bool) {
	switch t := v.(type) {
	case string:
		if t != "" {
			return t, true
		}
	case map[string]interface{}:
		if id, ok := t["id"].(string); ok && id != "" {
			return id, true
		}
	}
	return "", false
}

// ProofVerifyOpt configures VerifyProof and VerifyDetachedProof. A nil option is
// refused with jose.ErrInvalidArgument.
type ProofVerifyOpt func(*proofVerifyConfig)

type proofVerifyConfig struct {
	// expectedPurpose is the proof purpose the verifier is performing.
	// Empty means the caller did not say, and the purpose written in the
	// proof is the one that is checked.
	expectedPurpose string
	// kind is what the document is; DocumentKind(0) reads it from the type.
	kind DocumentKind
	// maxProofs caps the proofs a document may carry; 0 means no cap.
	maxProofs int
	// acceptKey is the rule for a key's revoked and expires; nil accepts neither.
	acceptKey didresolver.AcceptKeyFunc
	// signedChallenge refuses a proof that does not sign its challenge and
	// domain.
	signedChallenge bool
	// jsonld is what canonicalizing the document takes from the caller, pinned
	// for the one verification.
	jsonld processor.JSONLDOptions
	// lossyLegacyHex checks a legacy hex proof that does not verify over the
	// standard canonical form once more over the lossy form SDK v1.15.1 and
	// earlier hashed (ldproc.LegacyCanonicalizeDocument): a term, type or
	// relative id the form cannot expand is dropped, not refused. The signature
	// then does not cover such a member, so anyone holding the document can add
	// or change it. A Data Integrity proof with a multibase proofValue is not
	// affected.
	lossyLegacyHex bool
	// legacyForm checks an EcdsaSecp256k1Signature2019 or multibase
	// ecdsa-rdfc-2019 proof that does not verify over the standard canonical
	// form once more over the form SDK v1.11.0 to v1.15.1 signed
	// (ldproc.LegacyCanonicalize, piprate/json-gold v0.7.0). That form refuses an
	// undefined term, as the standard form does, but writes an error text in
	// place of an @json array, null or string (except a string holding a JSON
	// object or array that JCS accepts, which is signed in that form), and drops
	// an http(s) IRI ld.IsURL of that version rejects (2,083 characters or more, a
	// space, an invalid host) and a value whose language tag is not well-formed.
	// The signature does not cover such a value: anyone holding the document can
	// add, change or remove it. A JsonWebSignature2020 proof that does not verify
	// is checked once more as v1.8.0 to v1.15.1 made it (the lossy form, no proof
	// options, RS and PS algorithms, any PSS salt).
	//
	// It also accepts a proof member of "" that nobody signed (verifyAsReceived).
	legacyForm bool

	// signed is where diproof.CollectSigned has the signed statements stored.
	signed *[]string
}

// Only vc.WithLegacyDocuments and vp.WithLegacyDocuments turn the two old forms
// on, through internal/legacydoc, and they are removed with those options.
func init() {
	legacyctx.ProofOption = func(lossyHex bool) any {
		return ProofVerifyOpt(func(c *proofVerifyConfig) { c.lossyLegacyHex, c.legacyForm = lossyHex, true })
	}
	diproof.CollectSigned = func(form *[]string) any {
		return ProofVerifyOpt(func(c *proofVerifyConfig) { c.signed = form })
	}
}

func proofVerifyConfigFrom(opts []ProofVerifyOpt) (proofVerifyConfig, error) {
	var cfg proofVerifyConfig
	if err := optrules.RefuseNil(opts); err != nil {
		return cfg, fmt.Errorf("jsonmap: %w", err)
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	cfg.jsonld = cfg.jsonld.Pinned()
	return cfg, nil
}

// WithExpectedProofPurpose is the expectedProofPurpose of Data Integrity 1.0
// §4.4. When set, a Data Integrity proof whose proofPurpose differs is
// refused with ErrProofPurposeMismatch before any DID is resolved. A JwtProof2020 proof carries no
// proofPurpose: it is checked under assertionMethod on a credential and
// authentication on a presentation (WithDocumentKind), and any other expected
// purpose is refused the same way, also before any DID is resolved. The purpose never chooses the kind.
func WithExpectedProofPurpose(purpose string) ProofVerifyOpt {
	return func(cfg *proofVerifyConfig) {
		if purpose == "" {
			return
		}
		cfg.expectedPurpose = purpose
	}
}

// WithAcceptKey sets the rule for the revoked and the expires of each key that
// signed, as vc.WithAcceptKey says. nil is the default: neither.
func WithAcceptKey(accept didresolver.AcceptKeyFunc) ProofVerifyOpt {
	return func(cfg *proofVerifyConfig) { cfg.acceptKey = accept }
}

// ErrChallengeUnsigned is returned, wrapped, when WithCheckSignedChallenge is
// passed and the signature of a proof covers the document alone. Use errors.Is
// to test.
var ErrChallengeUnsigned = errors.New("the proof does not sign its challenge and domain")

// WithCheckSignedChallenge refuses, with ErrChallengeUnsigned, a proof whose
// signature does not cover proof.challenge and proof.domain, for a caller that
// compares them with what it expects (Data Integrity 1.0 §4.4): whoever holds
// such a document can write any value there. §4.4 does not name the case, since
// a proof made by the suite signs all its options (VC DI ECDSA 1.0 §3.2.5): the
// refusal is this SDK's rule for two old proofs it still reads, the
// ecdsa-rdfc-2019 one with a hex proofValue of SDK v1.10.0 and earlier, and the
// JsonWebSignature2020 one of v1.8.0 to v1.15.1 that WithLegacyDocuments of vc
// and vp accepts.
//
// It does not refuse a JwtProof2020 proof, whose JWT signs a nonce and an aud but
// not these two members: compare the nonce and the aud, never proof.challenge
// and proof.domain. VerifyProof itself compares none of the four.
func WithCheckSignedChallenge() ProofVerifyOpt {
	return func(cfg *proofVerifyConfig) { cfg.signedChallenge = true }
}

// DocumentKind is what the document VerifyProof checks is. Only a
// JwtProof2020 proof reads it: its JWT is compared with the issuer of a
// credential and with the holder of a presentation.
type DocumentKind int

const (
	// Credential is a verifiable credential (VCDM 1.1 §4); its JwtProof2020
	// JWT carries the vc claim (§6.3.1), and this SDK checks it under
	// assertionMethod.
	Credential DocumentKind = iota + 1
	// Presentation is a verifiable presentation (VCDM 1.1 §4.10); its
	// JwtProof2020 JWT carries the vp claim, and this SDK checks it under
	// authentication.
	Presentation
)

func (k DocumentKind) purpose() signerkey.Purpose {
	switch k {
	case Credential:
		return signerkey.AssertionMethod
	case Presentation:
		return signerkey.Authentication
	}
	return signerkey.Unstated
}

// WithDocumentKind says whether the document is a credential or a
// presentation. Only a JwtProof2020 proof reads it: a JWT that carries the
// claim of the other kind is refused (crypto.ErrJwtProofBinding), and so are a
// document whose type names the other kind, or both (jose.ErrMalformed), and a
// value other than Credential or Presentation (jose.ErrInvalidArgument).
// DocumentKind(0) is the same as not passing the option: the kind is then read
// from the document's type, and a type that names neither is refused too
// (jose.ErrMalformed). The vc and vp packages always pass it to VerifyProof.
func WithDocumentKind(kind DocumentKind) ProofVerifyOpt {
	return func(cfg *proofVerifyConfig) {
		cfg.kind = kind
	}
}

// ErrTooManyKeyTries is returned, wrapped, when a JwtProof2020 proof names no
// kid and finding its key would take more than 16 signature checks: the
// signer's DID lists more than 16 keys for the proof purpose, or the proofs of
// one document have used the 16 tries up. The signer names its key in kid to
// pass. Use errors.Is to test.
var ErrTooManyKeyTries = signerkey.ErrTooManyKeyTries

// ErrTooManyProofs is returned, wrapped with the counts, when a document
// carries more proofs than WithMaxProofs allows.
var ErrTooManyProofs = errors.New("too many proofs")

// ErrProofPurposeMismatch is returned, wrapped, when WithExpectedProofPurpose
// names a purpose other than the proofPurpose of a Data Integrity proof, or
// than the one a JwtProof2020 proof is checked under on this kind of document.
// Use errors.Is to test.
var ErrProofPurposeMismatch = errors.New("proof purpose does not match the expected proof purpose")

// WithMaxProofs refuses a document that carries more than n proofs, before any
// proof is parsed or DID resolved. Each proof costs a signature check and a
// canonicalization of its own configuration; proofs from one DID share one
// resolution. An ecdsa-sd-2023 derived proof also costs one signature check
// per non-mandatory revealed statement, so the cap bounds the number of
// proofs, not the cost of each. A verifier that serves untrusted callers sets
// the most proofs its documents carry. The count is of the whole document,
// also when VerifyProof checks only the proof of one targetVM. n <= 0 leaves
// the set unbounded, which is the default.
func WithMaxProofs(n int) ProofVerifyOpt {
	return func(cfg *proofVerifyConfig) {
		cfg.maxProofs = max(n, 0)
	}
}

// WithJSONLDOptions sets what canonicalizing the document for its proofs takes
// from the caller: the loader of the contexts this SDK does not bundle, and the
// limits. json-gold refuses an operation that applies scoped contexts more
// times than jsonld.MaxScopedContextUses, with
// processor.ErrTooManyScopedContextUses, and the processor refuses a body or a
// proof configuration that holds more values than jsonld.MaxValues, with
// processor.ErrTooManyValues, or longer paths than jsonld.MaxPathBytes, with
// processor.ErrPathsTooLong, before json-gold runs.
func WithJSONLDOptions(jsonld processor.JSONLDOptions) ProofVerifyOpt {
	return func(cfg *proofVerifyConfig) {
		cfg.jsonld = jsonld
	}
}

// checkRawProof applies the rules that read the proof as received, before any
// DID is resolved: the decoder drops the members they are about.
func checkRawProof(proofType string, raw interface{}) error {
	if err := rejectPreviousProof(raw); err != nil {
		return err
	}
	m, _ := raw.(map[string]interface{})
	return diproof.CheckDates(proofType, m)
}

// rejectPreviousProof refuses a proof chain. Data Integrity 1.0 §4.5 needs
// the referenced proofs inside the signed input, which this SDK does not
// build. It reads the raw proof: the decoder drops "previousProof": null.
func rejectPreviousProof(raw interface{}) error {
	m, _ := raw.(map[string]interface{})
	if _, ok := m["previousProof"]; ok {
		return fmt.Errorf("proof has previousProof: proof chains are not supported, only proof sets")
	}
	return nil
}

// proofPurposeDisagrees reports a Data Integrity proof whose proofPurpose is
// not the one the verifier asked for. A verifier that passed no purpose does
// not disagree with anything.
func proofPurposeDisagrees(proof *dto.Proof, expected string) error {
	if expected == "" || proof == nil || proof.Type == JwtProof2020 {
		return nil
	}
	if proof.ProofPurpose == expected {
		return nil
	}
	return fmt.Errorf(
		"proof.proofPurpose %q does not match the proof purpose %q this verifier expects: %w",
		errtext.Clip(proof.ProofPurpose), errtext.Clip(expected), ErrProofPurposeMismatch)
}

// DocumentDigest returns the SHA-256 digest of the canonicalized document body.
// opts carries the loader of the contexts this SDK does not bundle.
func (m *JSONMap) DocumentDigest(opts ...processor.JSONLDOptions) ([]byte, error) {
	body, err := m.bodyWithoutProof()
	if err != nil {
		return nil, err
	}
	bodyCanonical, err := processor.Canonicalize(body, opts...)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(bodyCanonical)
	return digest[:], nil
}

// ProofHashData builds the 64-byte hashData of section 3.2.4 from an
// already computed document digest (GetSigningInput) and the proof options.
// The signer must sign SHA-256(hashData), not hashData itself. A created or
// expires that is not a date-time string with a time zone and a year from 0000 to
// 9999 is an error; VerifyProof reads a created without a time zone all the same.
// opts carries the loader of the contexts this SDK does not bundle.
func (m *JSONMap) ProofHashData(docHash []byte, proof *dto.Proof, opts ...processor.JSONLDOptions) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("jsonmap: JSONMap is nil")
	}
	if proof == nil {
		return nil, fmt.Errorf("jsonmap: proof is nil")
	}
	given := diproof.Normalize(*proof)
	if err := diproof.CheckDatesToSign(given.Type, given.ToMap()); err != nil {
		return nil, err
	}
	jsonld, err := ldproc.PinOptions(opts...)
	if err != nil {
		return nil, err
	}
	return m.proofHashData(docHash, &given, jsonld)
}

// proofHashData is ProofHashData with limits on canonicalizing the proof
// configuration, which carries every member of the proof.
func (m *JSONMap) proofHashData(docHash []byte, proof *dto.Proof, jsonld processor.JSONLDOptions) ([]byte, error) {
	if len(docHash) != sha256.Size {
		return nil, fmt.Errorf("document digest must be %d bytes, got %d", sha256.Size, len(docHash))
	}
	cfg, err := m.ecdsaProofConfig(proof)
	if err != nil {
		return nil, fmt.Errorf("failed to build proof configuration: %w", err)
	}
	cfgCanonical, err := diproof.CanonicalConfig(cfg, jsonld)
	if err != nil {
		return nil, fmt.Errorf("failed to canonicalize proof configuration: %w", err)
	}
	var docHash32 [sha256.Size]byte
	copy(docHash32[:], docHash)
	return concatHashData(sha256.Sum256(cfgCanonical), docHash32), nil
}
