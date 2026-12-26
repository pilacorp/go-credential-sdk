// Package jsonldform judges whether a credential or a presentation is
// well-formed, compacted JSON-LD whose terms are all defined: the half of the
// data model that reading members by name (internal/vcdm) cannot see. vc and
// vp share it.
//
// A refusal that blames the document wraps vcdm.ErrNonConformingDocument. One
// that does not (a context that could not be loaded, a limit reached) keeps
// the processor's error alone: it says nothing about the document, and the
// caller may try again.
package jsonldform

import (
	"errors"
	"fmt"
	"slices"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/compactform"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// Check enforces on the document of an enveloped payload what VC-JOSE-COSE
// §5.4 asks of it, "a well-formed compact JSON-LD document, as described in
// Verifiable Credentials Data Model v2.0", and VC Data Model 2.0 §5.2: the
// contexts define every term, or undefined-terms/v2 is the last of them.
// Safe-mode expansion refuses a term or type no context defines, a protected
// term redefined, and a relative identifier. Compacted form is judged on the
// members rules names, those the SDK reads by name: validUntil written as its
// full IRI would pass a verifier that looks for validUntil. How the signer
// writes the rest is not judged (compactform.CheckSigned).
//
// doc is the document alone: the caller leaves out the claims of the token.
func Check(doc map[string]interface{}, rules compactform.Rules, jsonld processor.JSONLDOptions) error {
	stripped, _ := withoutMisplacedUndefinedTerms(doc)
	if err := expand(stripped, "VC-JOSE-COSE §5.4, VC Data Model 2.0 §5.2", jsonld); err != nil {
		return err
	}
	return compacted(doc, rules, "VC-JOSE-COSE §5.4", jsonld)
}

// CheckPayload is Check for a payload being signed and CheckToken for one
// received. CheckToken looks for claims first, within limits Check does not
// have, so a payload being signed goes through that step too: one over them
// would be signed and then refused by CheckToken.
func CheckPayload(doc map[string]interface{}, rules compactform.Rules, sign bool, jsonld processor.JSONLDOptions) error {
	if !sign {
		return CheckToken(doc, rules, jsonld)
	}
	if err := Check(doc, rules, jsonld); err != nil {
		return err
	}
	// CheckToken leaves a document that is not well-formed to Check, which
	// passed this one.
	if _, err := ldproc.UndefinedMembers(doc, jsonld); err != nil && !ldproc.NotWellFormed(err) {
		return err
	}
	return nil
}

// CheckToken is Check for the payload of a received JWT, less the claims of
// the token the caller knows. The payload holds claims beside the document, and
// §5.4 says "All claims that are not understood MUST be ignored": a member at
// its root no context defines is such a claim and no part of the document, also
// when its name is a URI, as RFC 7519 §4.2 lets a claim's be. One deeper
// belongs to the document, and is refused when it is undefined.
//
// A root member named by a full IRI of the data model's vocabularies is no
// claim: it stays in the document and is judged there, as in a COSE payload.
//
// A claim that differs from a member of the data model only by case is ignored
// here like any other: names are compared exactly (RFC 7519 §7.3). A variant of
// a name that says who signed is refused by signerkey.SignerOf and
// joseenv.RefuseVCVPClaims.
//
// A document being signed goes to Check: whoever writes it owes every term a
// definition, and a misspelt member would reach every verifier as an ignored
// claim.
func CheckToken(payload map[string]interface{}, rules compactform.Rules, jsonld processor.JSONLDOptions) error {
	claims, err := ldproc.UndefinedMembers(payload, jsonld)
	if ldproc.NotWellFormed(err) {
		return Check(payload, rules, jsonld) // it says what is wrong with the document
	}
	if err != nil {
		return err // the document was not judged: a context could not be loaded, a limit was reached
	}
	claims = slices.DeleteFunc(claims, compactform.IsVCDMIRI)
	return Check(jwtutil.WithoutMembers(payload, claims...), rules, jsonld)
}

// Covered says what making or checking the proofs of a JSON document, and the
// checks its route runs with them, have already established.
type Covered struct {
	// Terms: no term is undefined (proofset.RefusesUndefinedTerms).
	Terms bool
	// CompactedForm: compactform.Check ran on the document. A document it did
	// not run on has only proofs that sign its JSON (JwtProof2020).
	CompactedForm bool
}

// CheckJSON enforces what is left of VC Data Model 2.0 §1.3 (a conforming
// document is compacted JSON-LD) and §5.2 on a JSON document, after what
// covered says. VC Data Model 1.1 has no such rules, so a document under
// another context passes.
//
// A proof that refuses an undefined term lets every term pass once
// undefined-terms/v2 is named, wherever that stands. So the document is
// expanded here when it names that context elsewhere than last, also when
// covered.Terms is set.
func CheckJSON(doc map[string]interface{}, rules compactform.Rules, covered Covered, jsonld processor.JSONLDOptions) error {
	if !vcdm.StartsWithV2(doc["@context"]) {
		return nil
	}
	stripped, misplaced := withoutMisplacedUndefinedTerms(doc)
	if !covered.Terms || misplaced {
		if err := expand(withoutProofs(stripped), "VC Data Model 2.0 §5.2", jsonld); err != nil {
			return err
		}
	}
	if covered.CompactedForm {
		return nil
	}
	return compacted(withoutProofs(doc), rules, "VC Data Model 2.0 §1.3", jsonld)
}

// After runs check on a document the by-name rules returned byName for. A
// refusal of those rules stands. vcdm.ErrUnsupportedYear says nothing against
// the document, so it is returned only when check has nothing either.
func After(byName error, check func() error) error {
	if byName != nil && !errors.Is(byName, vcdm.ErrUnsupportedYear) {
		return byName
	}
	if err := check(); err != nil {
		return err
	}
	return byName
}

// withoutProofs returns doc without its proof and without the proof of each
// credential it carries: the terms of a proof are its suite's, not the
// document's.
func withoutProofs(doc map[string]interface{}) map[string]interface{} {
	out := jwtutil.WithoutMembers(doc, "proof")
	switch carried := out["verifiableCredential"].(type) {
	case map[string]interface{}:
		out["verifiableCredential"] = jwtutil.WithoutMembers(carried, "proof")
	case []interface{}:
		list := make([]interface{}, len(carried))
		for i, c := range carried {
			list[i] = c
			if credential, isObject := c.(map[string]interface{}); isObject {
				list[i] = jwtutil.WithoutMembers(credential, "proof")
			}
		}
		out["verifiableCredential"] = list
	}
	return out
}

func expand(doc map[string]interface{}, cite string, jsonld processor.JSONLDOptions) error {
	_, err := processor.ExpandJSONLD(doc, jsonld)
	if err == nil {
		return nil
	}
	if ldproc.NotWellFormed(err) {
		return fmt.Errorf("the document is not well-formed JSON-LD with every term defined by @context, or undefined-terms/v2 as its last value (%s): %w: %w",
			cite, err, vcdm.ErrNonConformingDocument)
	}
	return fmt.Errorf("the document could not be processed as JSON-LD (%s): %w", cite, err)
}

func compacted(doc map[string]interface{}, rules compactform.Rules, cite string, jsonld processor.JSONLDOptions) error {
	err := compactform.CheckSigned(doc, rules, jsonld)
	if errors.Is(err, processor.ErrNotCompactedForm) {
		return fmt.Errorf("%w (%s): %w", err, cite, vcdm.ErrNonConformingDocument)
	}
	if err != nil {
		return fmt.Errorf("the document could not be processed as JSON-LD (%s): %w", cite, err)
	}
	return nil
}

// withoutMisplacedUndefinedTerms returns doc without undefined-terms/v2 when
// its @context names it and not as the last value, and reports whether it did.
// §5.2 makes it the last value of a document "that does not use JSON-LD
// Contexts that define all terms used", so one whose other contexts define
// them all conforms wherever it stands.
func withoutMisplacedUndefinedTerms(doc map[string]interface{}) (map[string]interface{}, bool) {
	contexts, isList := doc["@context"].([]interface{})
	if !isList || len(contexts) == 0 || contexts[len(contexts)-1] == vcdm.ContextUndefinedTermsV2 {
		return doc, false
	}
	kept := make([]interface{}, 0, len(contexts))
	for _, c := range contexts {
		if c != vcdm.ContextUndefinedTermsV2 {
			kept = append(kept, c)
		}
	}
	if len(kept) == len(contexts) {
		return doc, false
	}
	out := jwtutil.WithoutMembers(doc, "@context")
	out["@context"] = kept
	return out, true
}
