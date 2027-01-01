package diproof

import "github.com/pilacorp/go-credential-sdk/credential/common/dto"

// ProofFor is the index of the proof jsonmap.VerifyProof verifies for targetVM.
func ProofFor(proofs []dto.Proof, targetVM string) (int, bool) {
	for i := range proofs {
		if proofs[i].VerificationMethod == targetVM {
			return i, true
		}
	}
	return 0, false
}

// RawList normalizes the proof field, or any member that holds one value or
// several, into a slice of raw entries,
// accepting a single object, []interface{}, or []map[string]interface{}.
func RawList(raw interface{}) []interface{} {
	if raw == nil {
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
