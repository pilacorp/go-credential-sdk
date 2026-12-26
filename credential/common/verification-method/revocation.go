package verificationmethod

import (
	"fmt"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

// Revocation reasons follow RFC 5280 §5.3.1 (CRL Reason Codes) naming where
// applicable. W3C CID 1.0 defines no reason; the SDK reads one in two tiers:
//
//	Soft reasons (any non-empty reason but keyCompromise, cACompromise,
//	  aACompromise and unspecified included) — the key retired and was not
//	  lost, so it still verifies, past its revoked time, until it expires.
//	  Used for planned key replacements and retirements. CID 1.0 §2.2 says
//	  such a key MUST NOT be used either; keeping it is the SDK's choice.
//	keyCompromise, or no reason — the key verifies nothing at or after its
//	  revoked time (CID 1.0 §2.2).
//
// Verifiers judge at the time they verify, never at a signing time the proof
// states (proof.created, iat): the signer writes that time, and CID 1.0
// §5.5.1 leaves only the present moment when the time of signing cannot be
// known reliably. didresolver.DefaultAcceptKey holds the same rule for
// digitalcredential.
//
// Reference: https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1
const (
	ReasonSuperseded    = "superseded"
	ReasonKeyCompromise = "keyCompromise"
)

// IsHardRevocationReason reports whether reason is keyCompromise, compared as
// written. Such a key verifies nothing at or after its revoked time and is
// never used to sign, even with no revoked time.
func IsHardRevocationReason(reason string) bool {
	return reason == ReasonKeyCompromise
}

// isLost reports whether vm says its key is lost, at any time: keyCompromise,
// or a revoked time, past or future, with no reason. It is the second tier
// above, read as a statement about the key, so a method that publishes the same
// key in another form can be judged by it. The SDK reads a soft reason as
// retiring the method, not as a statement against the key.
func isLost(vm *VerificationMethodEntry) bool {
	return IsHardRevocationReason(vm.RevocationReason) || vm.Revoked != nil && vm.RevocationReason == ""
}

// usableToVerifyAt refuses vm as the key of a proof verified at now, by the
// rule of didresolver.DefaultAcceptKey: expired at now, or revoked at or
// before now for keyCompromise or for no reason. A revocation is reported
// first and wraps ErrKeyRevoked, as when signing, so a compromised key that
// has also expired is still told apart.
//
// KeyInfo reads the zero time as no time at all, while 0001-01-01T00:00:00Z is
// a dateTimeStamp a document may state. A method stating it is refused, as the
// digitalcredential resolver drops it (didresolver keyInfo), before KeyInfo
// could read it as a key in force.
//
// The revocation is judged first, by the rule with expires left out, so the
// error names it whatever the expires; then the expiry.
func (vm *VerificationMethodEntry) usableToVerifyAt(now time.Time) error {
	if vm.Revoked != nil {
		if vm.Revoked.IsZero() {
			return vm.revokedError()
		}
		k := didresolver.KeyInfo{ID: vm.ID, Revoked: *vm.Revoked, RevocationReason: vm.RevocationReason, At: now}
		if !didresolver.DefaultAcceptKey(k) {
			return vm.revokedError()
		}
	}
	// RequireNotExpiredAt also refuses an expires at the zero instant.
	return vm.RequireNotExpiredAt(now)
}

// revokedError names vm, its revoked time and its reason, if any; the reason
// comes from a resolved document, so it is clipped.
func (vm *VerificationMethodEntry) revokedError() error {
	at := vm.Revoked.UTC().Format(time.RFC3339Nano)
	if vm.RevocationReason == "" {
		return fmt.Errorf("verification method %q was revoked at %s: %w", errtext.Clip(vm.ID), at, ErrKeyRevoked)
	}
	return fmt.Errorf("verification method %q was revoked at %s as %q: %w",
		errtext.Clip(vm.ID), at, errtext.Clip(vm.RevocationReason), ErrKeyRevoked)
}

// RequireUsableToVerify runs the key checks a verifier makes once a proof's
// signature holds, at the current time: vm not revoked (keyCompromise or no
// reason, at or after its revoked time) and not expired. The embedded-proof
// and the JWT and COSE verifiers all call it, so they hold a key to one rule,
// the one didresolver.DefaultAcceptKey holds for digitalcredential. A
// revocation wraps ErrKeyRevoked.
func (vm *VerificationMethodEntry) RequireUsableToVerify() error {
	return vm.usableToVerifyAt(time.Now())
}

// signableAt refuses vm as a key to sign with at now: it has a revoked time,
// past or future, it carries a hard reason, with or without a revoked time, or
// it has expired. A key whose revocation is announced is never used to sign,
// so whether what it signs verifies never turns on the verifier reading a
// signing time. A revocation is reported first and wraps ErrKeyRevoked, so a
// compromised key that has also expired is still told apart.
func (vm *VerificationMethodEntry) signableAt(now time.Time) error {
	if vm.Revoked != nil {
		return fmt.Errorf("verification method %q was revoked at %s: %w",
			errtext.Clip(vm.ID), vm.Revoked.UTC().Format(time.RFC3339Nano), ErrKeyRevoked)
	}
	if IsHardRevocationReason(vm.RevocationReason) {
		return fmt.Errorf("verification method %q revoked with hard reason %q: %w", errtext.Clip(vm.ID), errtext.Clip(vm.RevocationReason), ErrKeyRevoked)
	}
	return vm.RequireNotExpiredAt(now)
}
