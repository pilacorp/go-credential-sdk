package diproof

import (
	"fmt"
	"slices"

	"github.com/pilacorp/json-gold/ld"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/nquads"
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
	graph, err := readStatements(string(canonical))
	if err != nil {
		return err
	}

	// The proof is the node that has its type. A document whose context gives
	// the type another IRI, or that signs two such nodes, does not say which
	// statements the members are about.
	proofType, _ := config["type"].(string)
	proofs := graph.typed(securityVocab + proofType)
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
		for _, s := range graph[proofs[0]] {
			if s.Predicate.GetValue() != m.property {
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

// statements are those of a default graph, by subject.
type statements map[string][]*ld.Quad

func readStatements(canonical string) (statements, error) {
	dataset, err := nquads.Parse(canonical)
	if err != nil {
		return nil, err
	}
	s := statements{}
	for _, q := range dataset.Graphs["@default"] {
		s[q.Subject.GetValue()] = append(s[q.Subject.GetValue()], q)
	}
	return s, nil
}

// typed returns the nodes that have the type iri, sorted.
func (s statements) typed(iri string) []string {
	var ids []string
	for id, quads := range s {
		if slices.ContainsFunc(quads, func(q *ld.Quad) bool {
			return q.Predicate.GetValue() == ld.RDFType && ld.IsIRI(q.Object) && q.Object.GetValue() == iri
		}) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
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
