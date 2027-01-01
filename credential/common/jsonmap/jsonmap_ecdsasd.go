package jsonmap

import (
	"errors"
	"fmt"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/ecdsasd"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/common/util"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/sdverify"
)

// ECDSASD2023 is the cryptosuite identifier for the ecdsa-sd-2023
// selective-disclosure suite (P-256).
const ECDSASD2023 string = "ecdsa-sd-2023"

// dataIntegrityV2Context defines the Data Integrity proof terms
// (DataIntegrityProof, cryptosuite, proofPurpose, verificationMethod).
const dataIntegrityV2Context = "https://w3id.org/security/data-integrity/v2"

// ensureDataIntegrityContext appends the data-integrity context to @context when
// the document doesn't already define the proof terms (e.g. a VC 1.1 document
// using only the 2018 credentials context), so the secured document expands
// losslessly. A context adds no RDF triples, so the canonical statements — and
// therefore the signature — are unchanged.
//
// VCDM 2.0 §5.2 requires undefined-terms/v2 to be the last @context entry.
// When it is the trailing element, the DI context is inserted before it.
func (m *JSONMap) ensureDataIntegrityContext() {
	const credentialsV2 = "https://www.w3.org/ns/credentials/v2"
	covers := func(s string) bool { return s == credentialsV2 || s == dataIntegrityV2Context }

	switch c := (*m)["@context"].(type) {
	case nil:
		(*m)["@context"] = []interface{}{dataIntegrityV2Context}
	case string:
		if !covers(c) {
			(*m)["@context"] = []interface{}{c, dataIntegrityV2Context}
		}
	case []interface{}:
		for _, e := range c {
			if s, ok := e.(string); ok && covers(s) {
				return
			}
		}
		(*m)["@context"] = insertBeforeUndefinedTerms(c, dataIntegrityV2Context)
	case []string:
		// Go-built documents often use []string; normalize and re-run.
		generic := make([]interface{}, len(c))
		for i, s := range c {
			generic[i] = s
		}
		(*m)["@context"] = generic
		m.ensureDataIntegrityContext()
	case map[string]interface{}:
		// A bare inline context object defines no proof terms.
		(*m)["@context"] = []interface{}{c, dataIntegrityV2Context}
	}
}

// AddECDSASDBaseProof adds an ecdsa-sd-2023 base proof to the JSONMap. The body
// is left unchanged (blank nodes preserved); holders can later derive
// selective-disclosure proofs. mandatoryPointers lists claims (as JSON Pointers,
// RFC 6901) the issuer forces to always be disclosed; all other claims become
// selectively disclosable. The pointer "" is the whole document (RFC 6901 §5):
// every claim is mandatory. The base signature covers what WithChallenge and
// WithDomain set, and every proof derived from it carries them. A document with
// a member that is an ordered list (@list) is refused; the godoc of
// vc.ECDSASDCredential.AddProofByProvider says what to use instead.
func (m *JSONMap) AddECDSASDBaseProof(
	signerProvider signer.SignerProvider,
	verificationMethod, proofPurpose string,
	mandatoryPointers []string,
	opts ...ProofOpt,
) (err error) {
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
	// This writes the proof set rather than appending to it, so an existing
	// proof would be dropped without a word. Refused instead of appended: a
	// base proof is the issuer's statement of which claims a holder may
	// withhold, and a document carrying it beside an ordinary proof is a state
	// nothing produces on purpose.
	if existing, ok := (*m)[proofField]; ok && existing != nil {
		return fmt.Errorf(
			"jsonmap: the document already carries a proof; an ecdsa-sd-2023 base proof replaces the proof set, so remove the existing proof first if that is intended")
	}

	// The document is only mutated on the way to a signature; a failure must
	// leave the caller's document exactly as it was.
	restoreContext := m.contextSnapshot()
	defer func() {
		if err != nil {
			restoreContext()
		}
	}()

	// Ensure the proof's data-integrity terms are defined in @context (VC 1.1
	// documents only carry the 2018 credentials context).
	m.ensureDataIntegrityContext()

	proof := dto.Proof{
		Type:               DataIntegrityProof,
		Cryptosuite:        ECDSASD2023,
		Created:            time.Now().UTC().Format(time.RFC3339),
		VerificationMethod: verificationMethod,
		ProofPurpose:       proofPurpose,
		Challenge:          options.challenge,
		Domain:             domainValue(options.domain),
	}

	docNoProof, err := m.bodyWithoutProof()
	if err != nil {
		return err
	}

	// Both cryptosuites build the proof configuration here, so an
	// ecdsa-sd-2023 proof commits to the same option set an ecdsa-rdfc-2019
	// proof does.
	proofConfig, err := m.ecdsaProofConfig(&proof)
	if err != nil {
		return fmt.Errorf("jsonmap: failed to build proof configuration: %w", err)
	}

	proofValue, err := ecdsasd.CreateBaseProofWithOptions(
		docNoProof,
		proofConfig,
		mandatoryPointers,
		signerProvider,
		options.vmPub,
		options.jsonld,
	)
	if err != nil {
		return fmt.Errorf("jsonmap: create ecdsa-sd base proof: %w", err)
	}

	proof.ProofValue = proofValue
	m.setSingleProof(proof)
	return nil
}

// DeriveECDSASD produces a new JSONMap revealing only the mandatory claims plus
// the claims addressed by selectivePointers (JSON Pointers, RFC 6901), carrying
// a derived ecdsa-sd-2023 proof. The pointer "" is the whole document (RFC 6901
// §5): every claim is revealed. The receiver (a credential with an
// ecdsa-sd-2023 base proof) is left unchanged. opts carries the loader of the
// contexts this SDK does not bundle.
func (m *JSONMap) DeriveECDSASD(selectivePointers []string, opts ...processor.JSONLDOptions) (JSONMap, error) {
	if m == nil {
		return nil, fmt.Errorf("jsonmap: JSONMap is nil")
	}
	baseProof, ok := m.findECDSASDProof()
	if !ok {
		return nil, fmt.Errorf("jsonmap: credential has no ecdsa-sd-2023 proof to derive from")
	}

	docNoProof, err := m.bodyWithoutProof()
	if err != nil {
		return nil, err
	}
	jsonld, err := ldproc.PinOptions(opts...)
	if err != nil {
		return nil, fmt.Errorf("jsonmap: derive ecdsa-sd proof: %w", err)
	}

	revealDoc, derivedValue, err := ecdsasd.DeriveProof(docNoProof, baseProof.ProofValue, selectivePointers, jsonld)
	if err != nil {
		return nil, fmt.Errorf("jsonmap: derive ecdsa-sd proof: %w", err)
	}

	derivedProof, err := m.derivableProof(baseProof, jsonld)
	if err != nil {
		return nil, fmt.Errorf("jsonmap: derive ecdsa-sd proof: %w", err)
	}
	derivedProof.ProofValue = derivedValue

	result := JSONMap(revealDoc)
	result.setSingleProof(derivedProof)
	return result, nil
}

// derivableProof returns the proof that a derived one copies (VC DI ECDSA 1.0
// §3.6.6): p without each member of "" that Verify refuses in any proof, signed
// or not. Those are a date of "" and a member the canonical form cannot hold,
// such as an id of "". A limit of the caller that the proof does not fit says
// nothing about the member, so it is an error.
func (m *JSONMap) derivableProof(p dto.Proof, jsonld processor.JSONLDOptions) (dto.Proof, error) {
	kept, had := diproof.WithoutEmptyMembers(p)
	if !had {
		return p, nil
	}
	for name, value := range p.Extra {
		if _, ok := kept.Extra[name]; ok {
			continue
		}
		one, _ := diproof.WithoutEmptyMembers(p)
		one.Extra[name] = value
		config, err := m.ecdsaProofConfig(&one)
		if err == nil {
			err = diproof.CheckDates(p.Type, config)
		}
		if err == nil {
			_, err = diproof.CanonicalConfig(config, jsonld)
		}
		if errors.Is(err, processor.ErrTooManyValues) || errors.Is(err, processor.ErrPathsTooLong) ||
			errors.Is(err, processor.ErrTooManyScopedContextUses) {
			return dto.Proof{}, err
		}
		if err == nil {
			kept.Extra[name] = value
		}
	}
	return kept, nil
}

// verifyECDSASDProof verifies an ecdsa-sd-2023 derived proof. ecdsasd refuses
// a base proof, through the same check as ecdsasd.VerifyProof.
func (m *JSONMap) verifyECDSASDProof(vm *verificationmethod.VerificationMethodEntry, proof *dto.Proof, cache *digestCache) (bool, error) {
	// ecdsa-sd-2023 standardizes on P-256; this SDK also accepts a secp256k1
	// issuer key as a non-standard extension.
	pub, err := verificationmethod.ECPubFromVM(vm)
	if err != nil {
		return false, err
	}

	canon, err := cache.sdCanonicalizer(m)
	if err != nil {
		return false, err
	}

	proofConfig, err := m.ecdsaProofConfig(proof)
	if err != nil {
		return false, fmt.Errorf("failed to build proof configuration: %w", err)
	}

	if err := sdverify.VerifyProof(canon, proofConfig, proof.ProofValue, pub, cache.jsonld); err != nil {
		return false, err
	}
	return true, nil
}

func (m *JSONMap) findECDSASDProof() (dto.Proof, bool) {
	proof, err := ParseRawToProof(m.getFirstProof())
	if err != nil {
		return dto.Proof{}, false
	}
	if proof.Type == DataIntegrityProof && proof.Cryptosuite == ECDSASD2023 {
		return proof, true
	}
	return dto.Proof{}, false
}

// bodyWithoutProof returns a deep copy of the JSONMap without the proof field.
func (m *JSONMap) bodyWithoutProof() (map[string]interface{}, error) {
	full, err := m.ToMap()
	if err != nil {
		return nil, fmt.Errorf("jsonmap: copy body: %w", err)
	}
	delete(full, proofField)
	return full, nil
}

// setSingleProof sets proof to a single proof object.
func (m *JSONMap) setSingleProof(p dto.Proof) {
	(*m)[proofField] = util.SerializeProofs([]dto.Proof{p})
}
