package verificationmethod

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

// A verifier judges a key at the time it verifies, never at a signing time the
// proof states (W3C CID 1.0 §5.5.1). CID 1.0 §2.2: at or after revoked, and at
// or after expires, the key verifies nothing. The verifier's rule may decide
// otherwise over both, but for the zero instant, which it could not see. A
// revocation is reported first, with the expiry of a key that also ran out.
//
// The rule is didresolver's, at the version of digitalcredential that go.mod
// requires; its TestAcceptRevokedKeys holds the rows of the reasons too. A change
// of the rule reaches this table when go.mod moves to it: change these rows then.
func TestUsableToVerifyAt(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	var zero time.Time
	const revoked, expired, both, ok = "revoked", "expired", "revoked and expired", ""
	reasons, err := didresolver.AcceptRevokedKeys(ReasonSuperseded, "cessationOfOperation")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name             string
		revoked, expires *time.Time
		reason           string
		want             string // by default
		accepted         string // by a rule that accepts superseded and cessationOfOperation
	}{
		{"no revoked time", nil, nil, "", ok, ok},
		{"superseded, no revoked time", nil, nil, ReasonSuperseded, ok, ok},
		{"keyCompromise, no revoked time", nil, nil, ReasonKeyCompromise, ok, ok},

		{"no reason, revoked later", &future, nil, "", ok, ok},
		{"superseded, revoked later", &future, nil, ReasonSuperseded, ok, ok},
		{"keyCompromise, revoked later", &future, nil, ReasonKeyCompromise, ok, ok},

		{"no reason, revoked now", &now, nil, "", revoked, revoked},
		{"superseded, revoked now", &now, nil, ReasonSuperseded, revoked, ok},
		{"keyCompromise, revoked now", &now, nil, ReasonKeyCompromise, revoked, revoked},

		{"no reason, revoked earlier", &past, nil, "", revoked, revoked},
		{"superseded, revoked earlier", &past, nil, ReasonSuperseded, revoked, ok},
		{"cessationOfOperation, revoked earlier", &past, nil, "cessationOfOperation", revoked, ok},
		{"a reason not accepted, revoked earlier", &past, nil, "affiliationChanged", revoked, revoked},
		{"an accepted reason spelled otherwise", &past, nil, "Superseded", revoked, revoked},
		{"keyCompromise, revoked earlier", &past, nil, ReasonKeyCompromise, revoked, revoked},

		{"superseded, revoked earlier, expires later", &past, &future, ReasonSuperseded, revoked, ok},
		{"superseded, revoked earlier, expires now", &past, &now, ReasonSuperseded, both, both},
		{"superseded, revoked earlier, expired", &past, &past, ReasonSuperseded, both, both},
		{"superseded, revoked later, expired", &future, &past, ReasonSuperseded, expired, expired},
		{"no reason, revoked earlier, expired", &past, &past, "", both, both},

		{"expires now", nil, &now, "", expired, expired},
		{"expires later", nil, &future, "", ok, ok},

		// 0001-01-01T00:00:00Z is a dateTimeStamp, but didresolver.KeyInfo
		// reads the zero time as no time; digitalcredential drops such a
		// method (didresolver keyInfo), so it is refused here too.
		{"no reason, revoked at the zero instant", &zero, nil, "", revoked, revoked},
		{"superseded, revoked at the zero instant", &zero, nil, ReasonSuperseded, revoked, revoked},
		{"expires at the zero instant", nil, &zero, "", expired, expired},
		{"superseded, revoked earlier, expires at the zero instant", &past, &zero, ReasonSuperseded, both, both},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := &VerificationMethodEntry{ID: "did:example:a#key-1", Revoked: tc.revoked, Expires: tc.expires, RevocationReason: tc.reason}
			atZero := tc.revoked == &zero || tc.expires == &zero
			all := ok // by a rule that accepts every key
			if atZero {
				all = tc.want
			}
			for name, c := range map[string]struct {
				accept didresolver.AcceptKeyFunc
				want   string
			}{
				"default":   {nil, tc.want},
				"reasons":   {reasons, tc.accepted},
				"every key": {func(didresolver.KeyInfo) bool { return true }, all},
				"what it is": {func(k didresolver.KeyInfo) bool {
					if atZero {
						t.Errorf("asked about %+v, which hides a time of the document", k)
					}
					want := didresolver.KeyInfo{ID: vm.ID, RevocationReason: tc.reason, At: now}
					if tc.revoked != nil {
						want.Revoked = *tc.revoked
					}
					if tc.expires != nil {
						want.Expires = *tc.expires
					}
					if k != want {
						t.Errorf("asked about %+v, want %+v", k, want)
					}
					return true
				}, all},
			} {
				err := vm.usableToVerifyAt(now, c.accept)
				if got := refusalOf(t, err); got != c.want {
					t.Errorf("%s: err = %v, want %q", name, err, c.want)
				}
			}
		})
	}

	// In force, and refused by the verifier: neither revoked nor expired.
	vm := &VerificationMethodEntry{ID: "did:example:a#key-1", Revoked: &future, Expires: &future}
	err = vm.usableToVerifyAt(now, func(didresolver.KeyInfo) bool { return false })
	if err == nil || errors.Is(err, ErrKeyRevoked) || !strings.Contains(err.Error(), "WithAcceptKey") {
		t.Errorf("err = %v, want the verifier's own rule named", err)
	}
}

func refusalOf(t *testing.T, err error) string {
	t.Helper()
	if err == nil {
		return ""
	}
	expired := strings.Contains(err.Error(), "expired at")
	switch {
	case errors.Is(err, ErrKeyRevoked) && expired:
		return "revoked and expired"
	case errors.Is(err, ErrKeyRevoked):
		return "revoked"
	case expired:
		return "expired"
	}
	return err.Error()
}

// The error of a key revoked for a reason a verifier may accept names the
// option; that of a key no verifier may accept does not.
func TestRevokedError_NamesTheOption(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	for reason, named := range map[string]bool{ReasonSuperseded: true, "cessationOfOperation": true, "": false, ReasonKeyCompromise: false} {
		vm := VerificationMethodEntry{ID: "did:example:a#key-1", Revoked: &past, RevocationReason: reason}
		usable := func(accept didresolver.AcceptKeyFunc) error {
			doc := DIDDocument{ID: "did:example:a", VerificationMethod: []VerificationMethodEntry{vm}}
			return doc.RequireUsableToVerify("assertionMethod", vm.ID, accept)
		}
		if err := usable(nil); err == nil || strings.Contains(err.Error(), "WithAcceptRevokedKeys") != named || strings.Contains(err.Error(), "WithAcceptKey accepts") != named {
			t.Errorf("%q: err = %v, want both options named: %v", reason, err, named)
		}
		// Another rule is in use: naming the option would not help.
		if err := usable(func(didresolver.KeyInfo) bool { return false }); !errors.Is(err, ErrKeyRevoked) || strings.Contains(err.Error(), "WithAcceptRevokedKeys") {
			t.Errorf("%q, refused by the verifier's rule: err = %v, want a revocation and no option", reason, err)
		}
		vm.Expires = &past
		if err := usable(nil); !errors.Is(err, ErrKeyRevoked) || strings.Contains(err.Error(), "WithAcceptRevokedKeys") {
			t.Errorf("%q, expired too: err = %v, want a revocation and no option", reason, err)
		}
	}
}

// The reason comes from a resolved document and the error from a verifier's
// log, so a line break or a terminal escape in it is written escaped.
func TestRevokedError_QuotesTheReason(t *testing.T) {
	var zero time.Time // refused whatever the reason
	vm := &VerificationMethodEntry{ID: "did:example:a#key-1", Revoked: &zero, RevocationReason: "x\n\x1b[31mok"}
	err := vm.usableToVerifyAt(time.Now(), nil)
	if !errors.Is(err, ErrKeyRevoked) || !strings.Contains(err.Error(), `as "x\n\x1b[31mok"`) {
		t.Fatalf("err = %q, want the reason quoted", err)
	}
	if strings.Contains(err.Error(), "WithAcceptRevokedKeys") {
		t.Errorf("err = %q names an option that does not help", err)
	}
	// The verifier's rule is not asked about the zero time, so it is not blamed.
	err = vm.usableToVerifyAt(time.Now(), func(didresolver.KeyInfo) bool { return true })
	if !errors.Is(err, ErrKeyRevoked) || strings.Contains(err.Error(), "rule") {
		t.Errorf("err = %q, want a revocation and no rule blamed", err)
	}
}
