// Package proofset says what the proofs of a JSON-LD document sign and which of
// them a verification checks. vc, vp and the checks they share read it.
package proofset

import (
	"fmt"
	"slices"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/compactform"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
)

// VerifiedProofs returns the proofs VerifyProof(resolver, targetVM, ...)
// of m verifies: every proof when targetVM is "", else the first proof whose
// verificationMethod is targetVM, or none. A check on what a proof carries
// beyond its signature reads this set, so it judges exactly the proofs whose
// signatures were checked and not one a caller merely attached.
func VerifiedProofs(m *jsonmap.JSONMap, targetVM string) ([]dto.Proof, error) {
	proofs, err := m.Proofs()
	if err != nil {
		return nil, err
	}
	if targetVM == "" {
		return proofs, nil
	}
	if i, ok := diproof.ProofFor(proofs, targetVM); ok {
		return proofs[i : i+1], nil
	}
	return nil, nil
}

// RequireProofFor refuses a targetVM no proof of m names, as VerifyProof does,
// for a document read without VerifyProof: a mistyped one would leave the
// checks on VerifiedProofs with nothing to read. It is not for a document about
// to be signed, whose proof is not there yet.
func RequireProofFor(m *jsonmap.JSONMap, targetVM string) error {
	if targetVM == "" {
		return nil
	}
	proofs, err := VerifiedProofs(m, targetVM)
	if err == nil && len(proofs) == 0 {
		err = fmt.Errorf("no proof found for verification method %q", errtext.Clip(targetVM))
	}
	return err
}

// RequireSigner refuses a document none of whose proofs was made by the party
// it names in field, issuer or holder: the DID of a proof's verificationMethod
// is compared with it, letter for letter. It is the check VC Data Integrity 1.0
// §2.6 describes. One such proof is enough, since each covers the whole document
// and a proof set may hold those of other entities (§2.1.1).
//
// proofs are those VerifiedProofs gives, once VerifyProof has accepted them and
// the document's members are held to what was signed. A JwtProof2020 proof is
// the party's by then, when the document names one: VerifyProof looks its key up
// in the party's DID document.
//
// The error wraps refusal when the party signed nothing or is not named, and
// jose.ErrMalformed alone when field cannot be read.
// option ends the refusal of another DID, and only that one: it names what
// accepts such a signer, or is empty.
func RequireSigner(doc map[string]interface{}, proofs []dto.Proof, field string, refusal error, option string) error {
	value, present := doc[field]
	signers := make([]string, len(proofs))
	for i := range proofs {
		if proofs[i].Type == jsonmap.JwtProof2020 {
			if !present {
				return fmt.Errorf("%w: it names no %s, only the signing key", refusal, field)
			}
			return nil
		}
		var err error
		if signers[i], err = verificationmethod.DIDFromVerificationMethodURL(proofs[i].VerificationMethod); err != nil {
			return err
		}
	}
	if !present {
		return fmt.Errorf("%w: it names no %s, and its signer is %q", refusal, field, errtext.Clip(signers[0]))
	}
	party, err := jwtutil.Party(field, value)
	if err != nil {
		return err
	}
	if slices.Contains(signers, party) {
		return nil
	}
	if len(signers) > 1 {
		return fmt.Errorf("%w: none of the %d proofs is by the %s %q; the first is by %q%s", refusal, len(signers), field, errtext.Clip(party), errtext.Clip(signers[0]), option)
	}
	return fmt.Errorf("%w: the proof is by %q, not by the %s %q%s", refusal, errtext.Clip(signers[0]), field, errtext.Clip(party), option)
}

// signsStatements reports whether a proof of type suite signs the JSON-LD canonical
// form of its document. Every suite but JwtProof2020 does. A JwtProof2020
// proof signs the JWT, whose claims the document must repeat key by key, so
// its JSON is already bound by name and not through JSON-LD.
func signsStatements(suite string) bool { return suite != jsonmap.JwtProof2020 }

// CheckFormToSign refuses a document about to get the proof given when Verify
// would refuse its form: by rules or, where the proof signs statements, for
// diproof.SignedDocument. One with no statements to read is left to the signature. It
// returns the document as JSON without its proofs, and its node in the statements.
func CheckFormToSign(m *jsonmap.JSONMap, kind string, given dto.Proof, rules compactform.Rules, jsonld processor.JSONLDOptions) (map[string]interface{}, *diproof.Node, error) {
	body, err := m.ToMap()
	if err != nil {
		return nil, nil, fmt.Errorf("compact form check: serialize body: %w", err)
	}
	delete(body, "proof") // a new proof signs none of the others
	if err := compactform.Check(body, rules, jsonld); err != nil || !signsStatements(given.Type) {
		return body, nil, err
	}
	// On an error form is nil. Signing here reports it; an old-form proof that
	// AddCustomProof attaches can still be good for such a document.
	form, _ := processor.ToRDFNQuads(body, jsonld)
	signed, err := diproof.SignedDocument(form, kind, body, given.Cryptosuite == jsonmap.ECDSASD2023)
	return body, signed, err
}

// SignsCanonicalForm reports whether any proof on the document signs its
// JSON-LD canonical form (signsStatements). Proofs are read
// with Proofs, as VerifyProof reads them.
func SignsCanonicalForm(m *jsonmap.JSONMap) (bool, error) {
	proofs, err := m.Proofs()
	if err != nil {
		return false, err
	}
	for i := range proofs {
		if signsStatements(proofs[i].Type) {
			return true, nil
		}
	}
	return false, nil
}

// RefusesUndefinedTerms reports whether making or checking one of proofs
// refuses a document with a term its contexts do not define. The suites that
// canonicalize in safe mode do, the hex proofValue of SDK v1.10.0 and earlier
// included (LegacyHexCanonicalize). A JwtProof2020 signs a JWT. A suite this
// list does not name reports false, so the caller expands the document once
// more and leaves no term unchecked.
func RefusesUndefinedTerms(proofs ...dto.Proof) bool {
	for i := range proofs {
		switch proofs[i].Type {
		case jsonmap.EcdsaSecp256k1Signature2019, jsonmap.JsonWebSignature2020:
			return true
		case jsonmap.DataIntegrityProof:
			if proofs[i].Cryptosuite == jsonmap.ECDSASD2023 || proofs[i].Cryptosuite == jsonmap.ECDSARDFC2019 {
				return true
			}
		}
	}
	return false
}
