package verificationmethod

import (
	"errors"
	"testing"
	"time"
)

// A key both expired and revoked is reported as revoked when verifying, as
// when signing (signableAt): a verifier must still tell a compromised key
// apart from one that only ran out.
func TestRequireUsableToVerify_ReportsRevocationBeforeExpiry(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	signed := past.Add(-time.Hour)
	for _, tc := range []struct {
		name     string
		reason   string
		signedAt *time.Time
	}{
		{name: "keyCompromise, no signing time", reason: ReasonKeyCompromise},
		{name: "keyCompromise, signed before the revocation", reason: ReasonKeyCompromise, signedAt: &signed},
		{name: "superseded, no signing time", reason: ReasonSuperseded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := &VerificationMethodEntry{ID: "did:example:a#key-1", Expires: &past, Revoked: &past, RevocationReason: tc.reason}
			err := vm.RequireUsableToVerify(tc.signedAt, "iat")
			if !errors.Is(err, ErrKeyRevoked) {
				t.Fatalf("err = %v, want one wrapping ErrKeyRevoked", err)
			}
		})
	}
}
