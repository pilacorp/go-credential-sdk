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
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// JSONMap represents a JSON object as a map.
type JSONMap map[string]interface{}

const (
	proofField string = "proof"

	JwtProof2020                string = "JwtProof2020"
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

// LegacyHexCanonicalize returns the digest hex proofs from SDK <= v1.7.0 signed:
// SHA-256 of the canonicalized body with the proof removed. It does not cover
// any proof option (challenge, domain, created, ...), so it must only be used
// to verify those proofs, never to issue new ones — ecdsaHashData is the Data
// Integrity replacement.
func (m *JSONMap) LegacyHexCanonicalize() ([]byte, error) {
	return m.legacyHexCanonicalize(processor.JSONLDLimits{})
}

func (m *JSONMap) legacyHexCanonicalize(limits processor.JSONLDLimits) ([]byte, error) {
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

	canonicalDoc, err := processor.CanonicalizeDocument(doc, limits)
	if err != nil {
		return nil, fmt.Errorf("failed to canonicalize document: %w", err)
	}

	return processor.ComputeDigest(canonicalDoc)
}

// HasMultibaseProof reports whether the first proof carries a multibase
// proofValue (base58btc "z" or base64url "u"), i.e. a Data Integrity proof
// rather than a legacy hex one.
func (m *JSONMap) HasMultibaseProof() bool {
	proof, ok := m.getFirstProof().(map[string]interface{})
	if !ok {
		return false
	}
	pv, _ := proof["proofValue"].(string)
	return strings.HasPrefix(pv, MultibaseBase58BTCPrefix) || strings.HasPrefix(pv, "u")
}

// CanonicalizeFull canonicalizes the full JSONMap, including the proof field,
// with the legacy canonicalizer and returns its SHA-256 digest. Unlike
// LegacyHexCanonicalize, nothing is excluded.
func (m *JSONMap) CanonicalizeFull() ([]byte, error) {
	encoded, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSONMap: %w", err)
	}

	var doc map[string]interface{}
	if err := json.Unmarshal(encoded, &doc); err != nil {
		return nil, fmt.Errorf("failed to unmarshal JSONMap: %w", err)
	}

	canonicalDoc, err := processor.CanonicalizeDocument(doc)
	if err != nil {
		return nil, fmt.Errorf("failed to canonicalize document: %w", err)
	}

	return processor.ComputeDigest(canonicalDoc)
}

// ProofOpt configures proof creation.
type ProofOpt func(*proofOptions)

type proofOptions struct {
	vmPub     *ecdsa.PublicKey
	challenge string
	domain    string
}

// WithVMPublicKey verifies the fresh signature against the key the verification
// method publishes. Omit it to skip the check.
func WithVMPublicKey(pub *ecdsa.PublicKey) ProofOpt {
	return func(o *proofOptions) { o.vmPub = pub }
}

// WithChallenge sets proof.challenge — the verifier-issued nonce a presentation
// binds to so it cannot be replayed. It is part of the signed proof
// configuration (Data Integrity § 3.2.5).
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

func newProofOptions(opts ...ProofOpt) *proofOptions {
	o := &proofOptions{}
	for _, opt := range opts {
		opt(o)
	}
	return o
}

// AddECDSAProof adds an ECDSA proof to the JSONMap. verificationMethod must
// be a full DID URL (caller's responsibility to resolve/normalize).
func (m *JSONMap) AddECDSAProof(signerProvider signer.SignerProvider, verificationMethod, proofPurpose string, opts ...ProofOpt) (err error) {
	if m == nil {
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

	options := newProofOptions(opts...)
	proof := &dto.Proof{
		Type:               DataIntegrityProof,
		Created:            time.Now().UTC().Format(time.RFC3339),
		VerificationMethod: verificationMethod,
		ProofPurpose:       proofPurpose,
		Cryptosuite:        ECDSARDFC2019,
		Challenge:          options.challenge,
		Domain:             domainValue(options.domain),
	}

	hashData, err := m.ecdsaHashData(proof, nil)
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
// signature folded to low-S (lowSProof).
func (m *JSONMap) AddCustomProof(proof *dto.Proof) error {
	if m == nil {
		return fmt.Errorf("JSONMap is nil")
	}
	if proof == nil {
		return fmt.Errorf("proof is nil")
	}
	m.appendProof(lowSProof(*proof))

	return nil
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
	if err := rejectPreviousProof(proof.ToMap()); err != nil {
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

	cfg := proofVerifyConfigFrom(opts)
	ok, err := m.verifyOneProof(resolver, proof, cfg.expectedPurpose, &digestCache{limits: cfg.jsonldLimits})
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

// VerifyProof verifies the JSONMap's proof(s). It also runs the strict-purpose
// check: rejects proofs whose VM has a hard revocation reason, was revoked
// before proof.created, or is missing from the relationship array for
// proof.proofPurpose.
//
// When targetVM is empty, every proof in the set must verify (W3C proof set,
// AND semantics). When targetVM is a verification method URL, only the proof
// bound to that VM is verified (the others are ignored); an error is returned
// if no proof uses targetVM.
//
// resolver is required; callers must construct it (e.g. via
// verificationmethod.NewHTTPResolver(baseURL)) before invoking VerifyProof.
func (m *JSONMap) VerifyProof(resolver verificationmethod.ResolverProvider, targetVM string, opts ...ProofVerifyOpt) (bool, error) {
	if m == nil {
		return false, fmt.Errorf("JSONMap is nil")
	}
	if resolver == nil {
		return false, fmt.Errorf("document resolver is required")
	}
	cfg := proofVerifyConfigFrom(opts)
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
	expectedPurpose := cfg.expectedPurpose
	cache := &digestCache{limits: cfg.jsonldLimits}

	// Verify a single, caller-selected proof.
	if targetVM != "" {
		for i := range proofs {
			if proofs[i].VerificationMethod == targetVM {
				if err := rejectPreviousProof(raw[i]); err != nil {
					return false, fmt.Errorf("proof (%q): %w", errtext.Clip(targetVM), err)
				}
				ok, err := m.verifyOneProof(resolver, &proofs[i], expectedPurpose, cache)
				if err != nil {
					return false, fmt.Errorf("proof (%q): %w", errtext.Clip(targetVM), err)
				}
				return ok, nil
			}
		}
		return false, fmt.Errorf("no proof found for verification method %q", targetVM)
	}

	// W3C proof set: every proof must verify, each against its own
	// verification method. The body is the same for all proofs, so the
	// document digest is computed once per distinct canonical form and reused.
	return m.verifyProofSet(resolver, proofs, expectedPurpose, raw, cache)
}

// verifyProofSet verifies every proof in proofs against the JSONMap, using
// cache for canonicalization and resolving each DID once. Tests call this
// directly with their own cache so they can inspect cache.misses in parallel.
func (m *JSONMap) verifyProofSet(resolver verificationmethod.ResolverProvider, proofs []dto.Proof, expectedPurpose string, raw []interface{}, cache *digestCache) (bool, error) {
	resolver = &didMemo{inner: resolver}
	for i := range proofs {
		if err := rejectPreviousProof(raw[i]); err != nil {
			return false, fmt.Errorf("proof %d (%q): %w", i, errtext.Clip(proofs[i].VerificationMethod), err)
		}
		ok, err := m.verifyOneProof(resolver, &proofs[i], expectedPurpose, cache)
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
// across the proofs of one call and carries its JSON-LD limits; a nil cache
// computes them fresh with no limits.
func (m *JSONMap) verifyOneProof(resolver verificationmethod.ResolverProvider, proof *dto.Proof, expectedPurpose string, cache *digestCache) (bool, error) {
	if err := proofPurposeDisagrees(proof, expectedPurpose); err != nil {
		return false, err
	}
	// A non-string created (number, object, array) lands in proof.Extra as the
	// decoder's fallback, leaving proof.Created == "". Refuse it before
	// resolving so the caller sees the right error.
	if _, ok := proof.Extra["created"]; ok {
		return false, fmt.Errorf("invalid proof.created: it must be a date-time string, such as 2026-01-01T00:00:00Z")
	}
	signerDID, err := m.didForProof(proof)
	if err != nil {
		return false, err
	}
	doc, err := resolver.ResolveDocument(context.Background(), signerDID)
	if err != nil {
		return false, fmt.Errorf("failed to resolve DID document for %q: %w", errtext.Clip(signerDID), err)
	}
	// Each suite then looks its key up in doc, not always by signerDID (a
	// JwtProof2020 token's own kid), so the document is tied to it here.
	if err := verificationmethod.RequireDocumentOf(doc, signerDID); err != nil {
		return false, err
	}

	switch {
	case proof.Type == JwtProof2020:
		return m.verifyJWTProof(doc, proof)

	// One type, one verifier. A second branch used to sit here for an in-house
	// shape that shared this type name but carried a hex proofValue, and it read
	// the public key out of proof.verificationMethod instead of out of doc — so
	// a proof that brought its own key verified against that key, and dropping
	// jws from a credential signed with this suite was enough to reach it (#89).
	// authen-service issued that shape between 2025-07-18 and 2025-08-14, before
	// it moved onto this SDK; those documents are rejected now, deliberately,
	// because a key taken from the proof cannot tell them apart from a forgery.
	case proof.Type == EcdsaSecp256k1Signature2019:
		return m.verifyEcdsaSecp256k1Proof(doc, proof, cache)

	case proof.Type == DataIntegrityProof && proof.Cryptosuite == ECDSARDFC2019:
		return m.verifyDataIntegrityProof(doc, proof, cache)

	case proof.Type == DataIntegrityProof && proof.Cryptosuite == ECDSASD2023:
		return m.verifyECDSASDProof(doc, proof, cache)

	case proof.Type == JsonWebSignature2020:
		return m.verifyJWSProof(doc, proof, cache)

	default:
		return false, fmt.Errorf("unsupported proof type: %q", errtext.Clip(proof.Type))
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
	if did := didFromVMURL(proof.VerificationMethod); did != "" {
		return did, nil
	}
	// JwtProof2020 may name its verification method only in the JWS kid.
	if proof.Type == JwtProof2020 {
		if vmURL, err := jwtVerificationMethodURL(*m); err == nil {
			if did := didFromVMURL(vmURL); did != "" {
				return did, nil
			}
		}
	}
	return "", fmt.Errorf(
		"proof verificationMethod %q is not a DID URL; it must name a key in the signer's DID document",
		errtext.Clip(proof.VerificationMethod))
}

// didFromVMURL extracts the DID prefix from a verification method URL
// ("did:x:y#key-1" → "did:x:y"); returns "" when vm is not a DID URL.
func didFromVMURL(vm string) string {
	if !strings.HasPrefix(vm, "did:") {
		return ""
	}
	if i := strings.IndexByte(vm, '#'); i > 0 {
		return vm[:i]
	}
	return vm
}

// verifyECDSA verifies an ECDSA-signed JSONMap. A "z" prefix selects the
// spec-conformant path, anything else the legacy hex path (secp256k1 proofs
// issued by SDK <= v1.7.0, which also carry cryptosuite ecdsa-rdfc-2019).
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

	// Legacy hex proofs (SDK <= v1.7.0) sign the body only, so challenge and
	// domain are not covered by the signature; verifiers must prevent replay
	// themselves. TODO(after the 14-day grace period): reject hex proofs that
	// carry challenge or domain.

	doc, err := cache.legacyHexCanonicalize(m)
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
// When cache is non-nil, the DocumentDigest is fetched from (or stored in) the
// cache instead of being recomputed.
func (m *JSONMap) ecdsaHashData(proof *dto.Proof, cache *digestCache) ([]byte, error) {
	docHash, err := cache.documentDigest(m)
	if err != nil {
		return nil, fmt.Errorf("failed to hash document: %w", err)
	}
	return m.proofHashData(docHash, proof, cache.jsonldLimits())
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

func (m *JSONMap) verifyJWTProof(doc *verificationmethod.DIDDocument, proof *dto.Proof) (bool, error) {
	// Extract the JWT from THIS proof, not from the document, so proof sets
	// verify each proof against its own JWT.
	jwtStr, _ := proof.Extra["jwt"].(string)
	if jwtStr == "" {
		return false, fmt.Errorf("JwtProof2020 proof is missing jwt")
	}
	// The header first: a malformed one is reported as such, not as a
	// missing or mismatched kid.
	if err := jwtproof.CheckHeader(jwtStr); err != nil {
		return false, err
	}

	// Resolve the VM from the proof's own verificationMethod, with kid fallback.
	vmURL := proof.VerificationMethod
	if kid, hasKid := crypto.JwtKid(jwtStr); hasKid {
		if vmURL == "" {
			vmURL = kid
		} else {
			// Both kid (signed header) and proof.verificationMethod (unsigned)
			// are present — they must name the same VM. Normalise a relative
			// "#fragment" kid against the DID document ID before comparing.
			normKid := kid
			if strings.HasPrefix(kid, "#") && doc != nil {
				normKid = doc.ID + kid
			}
			normVM := proof.VerificationMethod
			if strings.HasPrefix(normVM, "#") && doc != nil {
				normVM = doc.ID + normVM
			}
			if normKid != normVM {
				return false, fmt.Errorf(
					"JWT kid %q does not match proof.verificationMethod %q: %w",
					errtext.Clip(kid), errtext.Clip(proof.VerificationMethod), crypto.ErrJwtProofBinding)
			}
		}
	}
	if vmURL == "" {
		return false, fmt.Errorf("token is missing verification method id (kid/verificationMethod)")
	}

	vm, err := verificationmethod.FindVerificationMethod(doc, vmURL)
	if err != nil {
		return false, fmt.Errorf("failed to resolve verification method: %w", err)
	}
	// CID 1.0 §3.3, as the Data Integrity and JWT routes check it: the method
	// and the document belong to the DID the method names.
	if err := verificationmethod.RequireController(doc, vm); err != nil {
		return false, err
	}
	pub, err := verificationmethod.ECPubFromVM(vm)
	if err != nil {
		return false, err
	}

	signedAt, err := crypto.VerifyJwtProofToken((map[string]interface{})(*m), jwtStr, pub)
	if err != nil {
		return false, err
	}

	// The signed time from the JWT (iat, else nbf) is the trustworthy
	// creation timestamp. proof.created sits in the unsigned proof object;
	// if present it must agree with the signed time, to the second.
	signedAtStr := ""
	if !signedAt.IsZero() {
		signedAtStr = signedAt.UTC().Format(time.RFC3339)
		if proof.Created != "" {
			created, err := parseCreated(proof.Created)
			if err != nil {
				return false, err
			}
			if created.Unix() != signedAt.Unix() {
				return false, fmt.Errorf(
					"proof.created %s differs from JWT signed time %s: %w",
					proof.Created, signedAtStr, crypto.ErrJwtProofBinding)
			}
		}
	}

	purpose := "assertionMethod"
	if crypto.BodyIsPresentation((map[string]interface{})(*m)) {
		purpose = "authentication"
	}
	if err := strictPurposeCheck(doc, vm, purpose, signedAtStr); err != nil {
		return false, err
	}
	return true, nil
}

func (m *JSONMap) verifyDataIntegrityProof(doc *verificationmethod.DIDDocument, proof *dto.Proof, cache *digestCache) (bool, error) {
	vm, err := verificationmethod.FindVerificationMethod(doc, proof.VerificationMethod)
	if err != nil {
		return false, fmt.Errorf("failed to resolve verification method: %w", err)
	}
	if err := verificationmethod.RequireController(doc, vm); err != nil {
		return false, err
	}
	pub, err := verificationmethod.ECPubFromVM(vm)
	if err != nil {
		return false, err
	}
	ok, err := m.verifyECDSA(pub, proof, cache)
	if err != nil || !ok {
		return ok, err
	}
	if err := strictPurposeCheck(doc, vm, proof.ProofPurpose, proof.Created); err != nil {
		return false, err
	}
	return true, nil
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

// CheckJwtProofTimes checks the nbf and exp of the JWT of each JwtProof2020
// proof at the current time, widened by leeway, as the JWT path does
// (jwtutil.CheckTimeClaims). Such a document is a VC-JWT or VP-JWT in JSON
// form and its validity is in those claims (VCDM 1.1 §6.3.1 moves
// issuanceDate to nbf and expirationDate to exp). Proofs are read with
// Proofs, as VerifyProof reads them, so both see the same set.
func (m *JSONMap) CheckJwtProofTimes(leeway time.Duration) error {
	proofs, err := m.Proofs()
	if err != nil {
		return err
	}
	for i := range proofs {
		if proofs[i].Type != JwtProof2020 {
			continue
		}
		jwtStr, _ := proofs[i].Extra["jwt"].(string)
		claims, err := jwtutil.DecodePayload(jwtStr)
		if err != nil {
			return fmt.Errorf("JwtProof2020 proof: %w", err)
		}
		if err := jwtutil.CheckTimeClaims(claims, leeway); err != nil {
			return err
		}
	}
	return nil
}

// SignsCanonicalForm reports whether any proof on the document signs its
// JSON-LD canonical form. Every suite but JwtProof2020 does. A JwtProof2020
// proof signs the JWT, whose claims the document must repeat key by key, so
// its JSON is already bound by name and not through JSON-LD. Proofs are read
// with Proofs, as VerifyProof reads them.
func (m *JSONMap) SignsCanonicalForm() (bool, error) {
	proofs, err := m.Proofs()
	if err != nil {
		return false, err
	}
	for i := range proofs {
		if proofs[i].Type != JwtProof2020 {
			return true, nil
		}
	}
	return false, nil
}

// rawProofList normalizes the proof field into a slice of raw proof entries,
// accepting a single object, []interface{}, or []map[string]interface{}.
func (m *JSONMap) rawProofList() []interface{} {
	raw, ok := (*m)[proofField]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case []interface{}:
		return v
	case []map[string]interface{}:
		out := make([]interface{}, len(v))
		for i := range v {
			out[i] = v[i]
		}
		return out
	default:
		return []interface{}{raw}
	}
}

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
// the struct has no field for are kept in Proof.Extra so the proof
// configuration hashed at verification time matches what the signer hashed.
func ParseRawToProof(proof interface{}) (dto.Proof, error) {
	if proof == nil {
		return dto.Proof{}, fmt.Errorf("JSONMap has no proof")
	}
	proofMap, ok := proof.(map[string]interface{})
	if !ok {
		return dto.Proof{}, fmt.Errorf("invalid proof format: expected map[string]interface{}, got %T", proof)
	}
	return dto.ProofFromMap(proofMap), nil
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

// ProofVerifyOpt configures VerifyProof and VerifyDetachedProof.
type ProofVerifyOpt func(*proofVerifyConfig)

type proofVerifyConfig struct {
	// expectedPurpose is the proof purpose the verifier is performing.
	// Empty means the caller did not say, and the purpose written in the
	// proof is the one that is checked.
	expectedPurpose string
	// maxProofs caps the proofs a document may carry; 0 means no cap.
	maxProofs int
	// jsonldLimits bounds the JSON-LD work of canonicalizing the document.
	jsonldLimits processor.JSONLDLimits
}

func proofVerifyConfigFrom(opts []ProofVerifyOpt) proofVerifyConfig {
	var cfg proofVerifyConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// WithExpectedProofPurpose is the expectedProofPurpose of Data Integrity 1.0
// §4.4. When set, a Data Integrity proof whose proofPurpose differs is
// refused before any DID is resolved. JwtProof2020 is left to its own check:
// that suite does not carry the purpose in a field this comparison can read.
func WithExpectedProofPurpose(purpose string) ProofVerifyOpt {
	return func(cfg *proofVerifyConfig) {
		if purpose == "" {
			return
		}
		cfg.expectedPurpose = purpose
	}
}

// ErrTooManyProofs is returned, wrapped with the counts, when a document
// carries more proofs than WithMaxProofs allows.
var ErrTooManyProofs = errors.New("too many proofs")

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

// WithJSONLDLimits bounds the JSON-LD work of canonicalizing the document for
// its proofs: json-gold refuses an operation that applies scoped contexts more
// times than limits.MaxScopedContextUses, with
// processor.ErrTooManyScopedContextUses, and the body or a proof configuration
// that holds more values than limits.MaxValues, with processor.ErrTooManyValues.
func WithJSONLDLimits(limits processor.JSONLDLimits) ProofVerifyOpt {
	return func(cfg *proofVerifyConfig) {
		cfg.jsonldLimits = limits
	}
}

// rejectPreviousProof refuses a proof chain. Data Integrity 1.0 §4.5 needs
// the referenced proofs inside the signed input, which this SDK does not
// build. It reads the raw proof: the decoder drops "previousProof": null and
// matches the key in any case.
func rejectPreviousProof(raw interface{}) error {
	m, _ := raw.(map[string]interface{})
	for k := range m {
		if strings.EqualFold(k, "previousProof") {
			return fmt.Errorf("proof has previousProof: proof chains are not supported, only proof sets")
		}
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
		"proof.proofPurpose %q does not match the proof purpose %q this verifier expects",
		errtext.Clip(proof.ProofPurpose), expected)
}

// parseCreated reads proof.created, a dateTimeStamp.
func parseCreated(s string) (time.Time, error) {
	t, err := vcdm.ParseDateTimeStamp(s)
	if err != nil {
		shown := s
		if len(shown) > 64 {
			shown = shown[:64] + "..."
		}
		return time.Time{}, fmt.Errorf("invalid proof.created timestamp %q: %w", shown, err)
	}
	return t, nil
}

// strictPurposeCheck enforces the post-crypto checks for multi-VM:
//  1. Key past its expires time → reject.
//  2. Hard revocation reason → reject (key compromised, all signatures invalid).
//  3. Revoked timestamp set and proof.created on/after revoked → reject.
//  4. VM id missing from the relationship array for proofPurpose → reject.
//
// Order is significant: expires and hard reasons short-circuit before the
// timestamp comparison so the verifier returns the strongest failure reason
// first.
func strictPurposeCheck(doc *verificationmethod.DIDDocument, vm *verificationmethod.VerificationMethodEntry, proofPurpose, proofCreated string) error {
	if err := vm.RequireNotExpiredAt(time.Now()); err != nil {
		return err
	}

	if verificationmethod.IsHardRevocationReason(vm.RevocationReason) {
		return fmt.Errorf("verification method %q revoked with hard reason %q", errtext.Clip(vm.ID), errtext.Clip(vm.RevocationReason))
	}

	// DI 1.0 §2.1: a present created must be an XML Schema dateTimeStamp
	// string. A revoked key needs created to show the proof came first.
	if proofCreated == "" && vm.Revoked != nil {
		return fmt.Errorf("verification method %q was revoked at %s; the proof has no created to show it was made earlier",
			errtext.Clip(vm.ID), vm.Revoked.UTC().Format(time.RFC3339))
	}
	var created time.Time
	if proofCreated != "" {
		// parseCreated's error already names the field and the value.
		parsed, err := parseCreated(proofCreated)
		if err != nil {
			return err
		}
		created = parsed
	}

	if vm.Revoked != nil {
		if !created.Before(*vm.Revoked) {
			return fmt.Errorf("verification method %q was revoked at %s; proof.created %s is not earlier",
				errtext.Clip(vm.ID), vm.Revoked.UTC().Format(time.RFC3339), created.UTC().Format(time.RFC3339))
		}
	}

	var arr []string
	switch proofPurpose {
	case "authentication":
		arr = doc.Authentication
	case "assertionMethod":
		arr = doc.AssertionMethod
	default:
		return fmt.Errorf("unsupported proofPurpose %q", errtext.Clip(proofPurpose))
	}
	if !idInArray(vm.ID, doc.ID, arr) {
		return fmt.Errorf("verification method %q is not granted purpose %q on DID %q",
			errtext.Clip(vm.ID), proofPurpose, errtext.Clip(doc.ID))
	}
	return nil
}

// idInArray reports whether vm.ID (full URL or fragment) appears in arr.
func idInArray(vmID, docID string, arr []string) bool {
	frag := vmID
	if i := len(docID); len(vmID) > i && vmID[:i] == docID && vmID[i] == '#' {
		frag = vmID[i:]
	}
	for _, ref := range arr {
		if ref == vmID || ref == frag {
			return true
		}
	}
	return false
}

// jwtVerificationMethodURL returns the verification method URL for a JWT proof.
func jwtVerificationMethodURL(m map[string]interface{}) (string, error) {
	if proofMap, ok := m["proof"].(map[string]interface{}); ok {
		if vm, ok := proofMap["verificationMethod"].(string); ok && vm != "" {
			return vm, nil
		}
		if jws, ok := proofMap["jws"].(string); ok && jws != "" {
			if kid, ok := jwsKid(jws); ok && kid != "" {
				return kid, nil
			}
		}
	}
	return "", fmt.Errorf("token is missing verification method id (kid/verificationMethod)")
}

// jwsKid pulls the kid claim out of the JWS header (first segment of a
// compact JWS, base64url-encoded JSON).
func jwsKid(jws string) (string, bool) {
	dot := -1
	for i := 0; i < len(jws); i++ {
		if jws[i] == '.' {
			dot = i
			break
		}
	}
	if dot <= 0 {
		return "", false
	}
	hdr, err := decodeJWSHeader(jws[:dot])
	if err != nil {
		return "", false
	}
	// The exact member: encoding/json into a struct also matched "KID".
	kid, _ := hdr["kid"].(string)
	return kid, kid != ""
}

// DocumentDigest returns the SHA-256 digest of the canonicalized document body.
func (m *JSONMap) DocumentDigest() ([]byte, error) {
	body, err := m.bodyWithoutProof()
	if err != nil {
		return nil, err
	}
	bodyCanonical, err := processor.Canonicalize(body)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(bodyCanonical)
	return digest[:], nil
}

// ProofHashData builds the 64-byte hashData of section 3.2.4 from an
// already computed document digest (GetSigningInput) and the proof options.
// The signer must sign SHA-256(hashData), not hashData itself.
func (m *JSONMap) ProofHashData(docHash []byte, proof *dto.Proof) ([]byte, error) {
	return m.proofHashData(docHash, proof, processor.JSONLDLimits{})
}

// proofHashData is ProofHashData with limits on canonicalizing the proof
// configuration, which carries every member of the proof.
func (m *JSONMap) proofHashData(docHash []byte, proof *dto.Proof, limits processor.JSONLDLimits) ([]byte, error) {
	if len(docHash) != sha256.Size {
		return nil, fmt.Errorf("document digest must be %d bytes, got %d", sha256.Size, len(docHash))
	}
	cfg, err := m.ecdsaProofConfig(proof)
	if err != nil {
		return nil, fmt.Errorf("failed to build proof configuration: %w", err)
	}
	cfgCanonical, err := processor.Canonicalize(cfg, limits)
	if err != nil {
		return nil, fmt.Errorf("failed to canonicalize proof configuration: %w", err)
	}
	var docHash32 [sha256.Size]byte
	copy(docHash32[:], docHash)
	return concatHashData(sha256.Sum256(cfgCanonical), docHash32), nil
}
