package compactform

import (
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// CheckReceived is Check for a document a verifier received under a proof
// over its RDF. Such a proof does not cover @context, and Check compares the
// JSON with the form the document's own @context gives it, so the context is
// validated first (VC Data Integrity 1.0 §4.6, processor.ValidateContext):
// bundled, or equal to one of approved. Then the proof, whose terms are its
// suite's, is dropped and the document checked.
//
// body is a copy the caller owns: its proof member is removed. A document
// being signed goes to Check: §4.6 is the verifier's step.
func CheckReceived(body map[string]interface{}, rules Rules, approved []interface{}, limits processor.JSONLDLimits) error {
	if err := processor.ValidateContext(body["@context"], approved, limits); err != nil {
		return err
	}
	delete(body, "proof")
	return Check(body, rules, limits)
}
