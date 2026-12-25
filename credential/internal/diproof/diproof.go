// Package diproof reads the dates a Data Integrity proof states about itself,
// created and expires (VC Data Integrity 1.0 §2.1), as package jwtproof reads
// the JWT of a JwtProof2020 proof. A JwtProof2020 proof is skipped: no
// standard defines the two members for it.
package diproof

import (
	"fmt"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// CheckDates refuses a proof whose created or expires is there and is not an
// XML Schema dateTimeStamp, as §2.1 requires of both, null and "" included.
// raw is the proof as received: the decoder of dto.Proof drops null and "".
func CheckDates(proofType string, raw map[string]interface{}) error {
	if proofType == jwtproof.ProofType {
		return nil
	}
	for _, name := range []string{"created", "expires"} {
		v, present := raw[name]
		if !present {
			continue
		}
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("invalid proof.%s: it must be a date-time string, such as 2026-01-01T00:00:00Z", name)
		}
		if _, err := parseDate(name, s); err != nil {
			return err
		}
	}
	return nil
}

// CheckExpires refuses, with jwt.ErrExpired, proofs of which one is at or past
// its expires, at the current time less leeway: §2.1, expires "specifies when
// the proof expires". It bounds the proof, not the document, so it is for a
// document whose proofs verified. A created in the future is not refused, as
// a JWT's iat is not. A proof the caller built may hold expires in Extra, which
// dto.Proof.ToMap writes out as proof.expires, so it is read there too.
func CheckExpires(proofs []dto.Proof, leeway time.Duration) error {
	for i := range proofs {
		stated := proofs[i].Expires
		if stated == "" {
			stated, _ = proofs[i].Extra["expires"].(string)
		}
		if proofs[i].Type == jwtproof.ProofType || stated == "" {
			continue
		}
		expires, err := parseDate("expires", stated)
		if err != nil {
			return err
		}
		if !time.Now().Add(-leeway).Before(expires) {
			return fmt.Errorf("the proof expired at its proof.expires, %s: %w", errtext.Clip(stated), jwt.ErrExpired)
		}
	}
	return nil
}

func parseDate(name, s string) (time.Time, error) {
	t, err := vcdm.ParseDateTimeStamp(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid proof.%s timestamp %q: %w", name, errtext.Clip(s), err)
	}
	return t, nil
}
