package verificationmethod

import (
	"fmt"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// Revocation reasons follow RFC 5280 §5.3.1 (CRL Reason Codes) naming where
// applicable. Pila keeps a minimal built-in taxonomy with two semantic tiers:
//
//	Soft reasons — credentials signed BEFORE the revoked timestamp remain
//	  valid. Used for planned key replacements and graceful key retirements.
//	Hard reasons — invalidate ALL credentials signed by the key, regardless
//	  of proof.created. Used when the private key is suspected or known to
//	  be compromised.
//
// Reference: https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1
const (
	ReasonSuperseded    = "superseded"
	ReasonKeyCompromise = "keyCompromise"
)

// IsHardRevocationReason reports whether the reason indicates a key
// compromise, in which case the verifiers of this module (vc, vp, jsonmap,
// jwt) reject every signature ever produced by the key.
func IsHardRevocationReason(reason string) bool {
	switch reason {
	// Only keyCompromise is "hard": this module's verifiers refuse ALL
	// proofs signed by this key, regardless of signing time.
	//
	// Other reasons (including custom ones) are treated as "soft": proofs
	// created BEFORE the revoked timestamp may remain valid (subject to policy).
	case ReasonKeyCompromise:
		return true
	}
	return false
}

// requireNotRevokedAt refuses a signature made with vm when vm was revoked with
// a hard reason, or revoked at or before signedAt, the time the signed document
// states (what names it in the error: "proof.created", "iat"). A nil signedAt
// shows no signing time, so any revocation refuses it. Every refusal wraps
// ErrKeyRevoked.
func (vm *VerificationMethodEntry) requireNotRevokedAt(signedAt *time.Time, what string) error {
	if IsHardRevocationReason(vm.RevocationReason) {
		return fmt.Errorf("verification method %q revoked with hard reason %q: %w", errtext.Clip(vm.ID), errtext.Clip(vm.RevocationReason), ErrKeyRevoked)
	}
	if vm.Revoked == nil {
		return nil
	}
	if signedAt == nil {
		return fmt.Errorf("verification method %q was revoked at %s and the proof has no %s to show it was signed earlier: %w",
			errtext.Clip(vm.ID), vm.Revoked.UTC().Format(time.RFC3339Nano), what, ErrKeyRevoked)
	}
	if !signedAt.Before(*vm.Revoked) {
		return fmt.Errorf("verification method %q was revoked at %s; %s %s is not earlier: %w",
			errtext.Clip(vm.ID), vm.Revoked.UTC().Format(time.RFC3339Nano), what, signedAt.UTC().Format(time.RFC3339Nano), ErrKeyRevoked)
	}
	return nil
}

// RequireUsableToVerify runs the key checks a verifier makes once a proof's
// signature holds: vm not revoked at signedAt (what names the signing time in
// the error), then not past its expires at the current time. The embedded-proof
// and the JWT and COSE verifiers both call it, so they hold a key to one rule.
// A revocation is reported first and wraps ErrKeyRevoked, as when signing, so a
// compromised key that has also expired is still told apart.
func (vm *VerificationMethodEntry) RequireUsableToVerify(signedAt *time.Time, what string) error {
	if err := vm.requireNotRevokedAt(signedAt, what); err != nil {
		return err
	}
	return vm.RequireNotExpiredAt(time.Now())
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
