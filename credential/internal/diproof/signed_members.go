package diproof

import (
	"fmt"
	"slices"

	"github.com/pilacorp/json-gold/ld"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/nquads"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

const securityVocab = "https://w3id.org/security#"

// members are the proof members the SDK or its caller reads by name (VC Data
// Integrity 1.0 §2.1), with the property the contexts map each to:
// credentials/v1 and v2, data-integrity/v2, security/v1 and v2 and the suite
// contexts agree on those they define. iri turns the value of a member whose
// object is an IRI into that IRI; it is nil for a literal.
var members = []struct {
	name     string
	property string
	iri      func(string) string
}{
	{"cryptosuite", securityVocab + "cryptosuite", nil},
	{"created", "http://purl.org/dc/terms/created", nil},
	{"expires", securityVocab + "expiration", nil},
	{"verificationMethod", securityVocab + "verificationMethod", func(v string) string { return v }},
	{"proofPurpose", securityVocab + "proofPurpose", purposeIRI},
	{"challenge", securityVocab + "challenge", nil},
	{"domain", securityVocab + "domain", nil},
	{"nonce", securityVocab + "nonce", nil},
	{"previousProof", securityVocab + "previousProof", func(v string) string { return v }},
}

// purposeIRI is the IRI of a proof purpose: the contexts name authentication
// authenticationMethod. A purpose that is none of these is an IRI itself.
func purposeIRI(purpose string) string {
	switch purpose {
	case "assertionMethod":
		return securityVocab + purpose
	case "authentication", "keyAgreement", "capabilityInvocation", "capabilityDelegation":
		return securityVocab + purpose + "Method"
	}
	return purpose
}

// CanonicalConfig returns the canonical N-Quads of config, a proof
// configuration (VC DI ECDSA 1.0 §3.2.5, §3.6.4), for hashing. It refuses, with
// processor.ErrNotCompactedForm, one whose members do not say what those
// N-Quads say about the proof.
//
// The signature covers the N-Quads and the SDK reads the members by name.
// Whoever holds the document writes its @context, so they could keep the
// N-Quads and put the signed challenge under another name, with a challenge of
// their choice that no statement carries (an alias of @index), or hide expires
// under @nest. VC Data Integrity 1.0 §2.4.1 has the application validate the
// contexts (§4.6) or do something equal; for the proof, comparing with the
// statements is that, and needs no list of trusted contexts. Signing goes
// through here too, so the SDK issues no proof its own verifiers refuse.
//
// Only type and the members above are compared: the SDK reads no other.
func CanonicalConfig(config map[string]interface{}, jsonld processor.JSONLDOptions) ([]byte, error) {
	canonical, err := processor.Canonicalize(config, jsonld)
	if err != nil {
		return nil, err
	}
	if err := checkSignedMembers(config, canonical); err != nil {
		return nil, err
	}
	return canonical, nil
}

// LegacyCanonicalConfig is CanonicalConfig over the canonical form SDK v1.11.0
// to v1.15.1 signed (ldproc.LegacyCanonicalize), for checking a proof those
// releases made: the members are held to what that form says, as on the
// standard one, so a proof retried over it cannot hide a member the standard
// check refuses. Removed with vc.WithLegacyDocuments.
func LegacyCanonicalConfig(config map[string]interface{}, jsonld processor.JSONLDOptions) ([]byte, error) {
	canonical, err := ldproc.LegacyCanonicalize(config, jsonld)
	if err != nil {
		return nil, err
	}
	if err := checkSignedMembers(config, canonical); err != nil {
		return nil, err
	}
	return canonical, nil
}

// checkSignedMembers refuses, with processor.ErrNotCompactedForm, a proof
// configuration whose members do not say what its canonical N-Quads say.
func checkSignedMembers(config map[string]interface{}, canonical []byte) error {
	dataset, err := nquads.Parse(string(canonical))
	if err != nil {
		return err
	}
	statements := dataset.Graphs["@default"]

	// The proof is the node that has its type. A document whose context gives
	// the type another IRI, or that signs two such nodes, does not say which
	// statements the members are about.
	proofType, _ := config["type"].(string)
	var proofs []string
	for _, s := range statements {
		if s.Predicate.GetValue() == ld.RDFType && ld.IsIRI(s.Object) && s.Object.GetValue() == securityVocab+proofType {
			proofs = append(proofs, s.Subject.GetValue())
		}
	}
	switch len(proofs) {
	case 0:
		return notSigned("type")
	case 1:
	default:
		return fmt.Errorf("%w: proof.type is the type of %d nodes the proof signs, so its members do not say which they are about", processor.ErrNotCompactedForm, len(proofs))
	}

	for _, m := range members {
		read, ok := stringsOf(config[m.name])
		if !ok {
			return notSigned(m.name)
		}
		if m.iri != nil {
			for i := range read {
				read[i] = m.iri(read[i])
			}
		}
		var signed []string
		for _, s := range statements {
			if s.Subject.GetValue() != proofs[0] || s.Predicate.GetValue() != m.property {
				continue
			}
			if ld.IsLiteral(s.Object) == (m.iri != nil) {
				return notSigned(m.name)
			}
			signed = append(signed, s.Object.GetValue())
		}
		if !sameSet(read, signed) {
			return notSigned(m.name)
		}
	}
	return nil
}

func notSigned(name string) error {
	return fmt.Errorf("%w: proof.%s is not what the proof signs under the document's @context", processor.ErrNotCompactedForm, name)
}

// stringsOf reads a member that is a string or a set of strings (§2.1), null
// being absent, as expansion drops it. ok is false for any other value.
func stringsOf(v interface{}) (out []string, ok bool) {
	switch t := v.(type) {
	case nil:
		return nil, true
	case string:
		return []string{t}, true
	case []interface{}:
		for _, e := range t {
			s, isString := e.(string)
			if !isString {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

// sameSet compares two lists as sets: RDF has neither order nor duplicates.
func sameSet(a, b []string) bool {
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// RefuseSignerVariants refuses a proof with a member that differs only by case
// from the one its signer is read from: verificationMethod, and the jwt of a
// JwtProof2020 proof. A caller may read them after Verify, and anyone can add a
// member to a legacy hex proof or beside the jwt of a JwtProof2020. proof holds
// the members under the names received.
func RefuseSignerVariants(proofType string, proof map[string]interface{}) error {
	if err := vcdm.RefuseCaseVariant("proof", proof, "verificationMethod"); err != nil {
		return err
	}
	if proofType != jwtproof.ProofType {
		return nil
	}
	return vcdm.RefuseCaseVariant("proof", proof, "jwt")
}
