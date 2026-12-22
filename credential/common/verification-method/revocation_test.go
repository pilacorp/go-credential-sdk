package verificationmethod

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// A verifier judges a key at the time it verifies, never at a signing time the
// proof states (W3C CID 1.0 §5.5.1). A key revoked with a stated reason other
// than keyCompromise stays usable until it expires (lead decision, as
// didresolver.DefaultAcceptKey); keyCompromise or no reason follows CID §2.2:
// refused at or after the revoked time. A revocation is reported before an
// expiry, so a compromised key that also ran out is still told apart.
func TestUsableToVerifyAt(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	var zero time.Time
	const revoked, expired, ok = "revoked", "expired", ""
	for _, tc := range []struct {
		name             string
		revoked, expires *time.Time
		reason           string
		want             string
	}{
		{name: "no revoked time", want: ok},
		{name: "keyCompromise with no revoked time", reason: ReasonKeyCompromise, want: ok},
		{name: "keyCompromise revoked later", revoked: &future, reason: ReasonKeyCompromise, want: ok},
		{name: "no reason, revoked later", revoked: &future, want: ok},
		{name: "no reason, revoked earlier", revoked: &past, want: revoked},
		{name: "no reason, revoked now", revoked: &now, want: revoked},
		{name: "keyCompromise revoked earlier", revoked: &past, reason: ReasonKeyCompromise, want: revoked},
		{name: "superseded revoked earlier", revoked: &past, reason: ReasonSuperseded, want: ok},
		{name: "other reason revoked earlier", revoked: &past, reason: "cessationOfOperation", want: ok},
		{name: "keyCompromise spelled otherwise counts as another reason", revoked: &past, reason: "KeyCompromise", want: ok},
		{name: "superseded revoked earlier, expired", revoked: &past, reason: ReasonSuperseded, expires: &past, want: expired},
		{name: "no reason revoked earlier, expired", revoked: &past, expires: &past, want: revoked},
		{name: "keyCompromise revoked earlier, expired", revoked: &past, reason: ReasonKeyCompromise, expires: &past, want: revoked},
		{name: "expires now", expires: &now, want: expired},
		{name: "expires later", expires: &future, want: ok},
		// 0001-01-01T00:00:00Z is a dateTimeStamp, but didresolver.KeyInfo
		// reads the zero time as no time; digitalcredential drops such a
		// method (didresolver keyInfo), so it is refused here too.
		{name: "no reason, revoked at the zero instant", revoked: &zero, want: revoked},
		{name: "keyCompromise revoked at the zero instant", revoked: &zero, reason: ReasonKeyCompromise, want: revoked},
		{name: "superseded revoked at the zero instant", revoked: &zero, reason: ReasonSuperseded, want: revoked},
		{name: "expires at the zero instant", expires: &zero, want: expired},
		{name: "keyCompromise revoked earlier, expires at the zero instant", revoked: &past, reason: ReasonKeyCompromise, expires: &zero, want: revoked},
		{name: "no reason revoked earlier, expires at the zero instant", revoked: &past, expires: &zero, want: revoked},
		{name: "superseded revoked earlier, expires at the zero instant", revoked: &past, reason: ReasonSuperseded, expires: &zero, want: expired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := &VerificationMethodEntry{ID: "did:example:a#key-1", Revoked: tc.revoked, Expires: tc.expires, RevocationReason: tc.reason}
			err := vm.usableToVerifyAt(now)
			switch tc.want {
			case ok:
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
			case revoked:
				if !errors.Is(err, ErrKeyRevoked) {
					t.Fatalf("err = %v, want one wrapping ErrKeyRevoked", err)
				}
			case expired:
				if err == nil || errors.Is(err, ErrKeyRevoked) || !strings.Contains(err.Error(), "expired at") {
					t.Fatalf("err = %v, want the expired error, not ErrKeyRevoked", err)
				}
			}
		})
	}
}

// The reason comes from a resolved document and the error from a verifier's
// log, so a line break or a terminal escape in it is written escaped.
func TestRevokedError_QuotesTheReason(t *testing.T) {
	var zero time.Time // refused whatever the reason
	vm := &VerificationMethodEntry{ID: "did:example:a#key-1", Revoked: &zero, RevocationReason: "x\n\x1b[31mok"}
	err := vm.usableToVerifyAt(time.Now())
	if !errors.Is(err, ErrKeyRevoked) || !strings.Contains(err.Error(), `as "x\n\x1b[31mok"`) {
		t.Fatalf("err = %q, want the reason quoted", err)
	}
}
