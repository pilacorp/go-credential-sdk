package jwtproof

import (
	"fmt"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
)

// ProofType is the proof type whose JWT this package reads.
const ProofType = "JwtProof2020"

// CheckTimes checks exp and nbf of the JWT of each JwtProof2020 proof among
// proofs at the current time widened by leeway (RFC 7519 §4.1.4, §4.1.5,
// jwtutil.CheckTimeClaims). Such a document is a VC 1.1 JWT in JSON form, so
// the JWT's own claims bind it whatever its body says. These are the claims
// every JwtProof2020 document is held to; what aud must say differs for a
// credential (CheckClaims) and a presentation, whose verifier checks it.
// It checks no signature: its answer means something only for a document whose
// proofs also verify, whichever of the two the caller checks first.
// Refusals wrap jwt.ErrExpired, jwt.ErrNotYetValid or jose.ErrMalformed.
func CheckTimes(proofs []dto.Proof, leeway time.Duration) error {
	return eachClaims(proofs, func(claims map[string]interface{}) error {
		return jwtutil.CheckTimeClaims(claims, leeway)
	})
}

// CheckClaims is CheckTimes plus the credential rule for aud: a present aud
// must list audience, the verifier's identity, where "" refuses any aud
// (RFC 7519 §4.1.3, jwtutil.CheckExpectedAudience). Refusals also wrap
// jwt.ErrAudience.
func CheckClaims(proofs []dto.Proof, leeway time.Duration, audience string) error {
	return eachClaims(proofs, func(claims map[string]interface{}) error {
		if err := jwtutil.CheckTimeClaims(claims, leeway); err != nil {
			return err
		}
		return jwtutil.CheckExpectedAudience(claims, audience)
	})
}

// Claims returns the decoded payload of the JWT of p, a JwtProof2020 proof.
// It checks no signature: call it on a proof whose signature was checked
// (proofset.VerifiedProofs).
func Claims(p dto.Proof) (map[string]interface{}, error) {
	jwtStr, _ := p.Extra["jwt"].(string)
	return jwtutil.DecodePayload(jwtStr)
}

// eachClaims calls check with the decoded payload of the JWT of each
// JwtProof2020 proof among proofs.
func eachClaims(proofs []dto.Proof, check func(map[string]interface{}) error) error {
	for i := range proofs {
		if proofs[i].Type != ProofType {
			continue
		}
		claims, err := Claims(proofs[i])
		if err == nil {
			err = check(claims)
		}
		if err != nil {
			return fmt.Errorf("JwtProof2020 proof: %w", err)
		}
	}
	return nil
}
