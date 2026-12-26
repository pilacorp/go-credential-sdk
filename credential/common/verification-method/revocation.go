package verificationmethod

import (
	"fmt"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

// Revocation reasons follow RFC 5280 §5.3.1 (CRL Reason Codes) naming where
// applicable. revocationReason is a property NDA documents add: W3C CID 1.0 and
// DID Core define none, so by default none changes when a key stops verifying: at
// or after its revoked time it verifies nothing (CID 1.0 §2.2). A verifier may
// decide otherwise with a rule of its own (vc.WithAcceptKey), or name the reasons
// it still accepts (vc.WithAcceptRevokedKeys), which it cannot for
// keyCompromise or for a key revoked with no reason.
//
// Verifiers judge at the time they verify, never at a signing time the proof
// states (proof.created, iat): the signer writes that time, and CID 1.0
// §5.5.1 leaves only the present moment when the time of signing cannot be
// known reliably. didresolver.DefaultAcceptKey and
// didresolver.AcceptRevokedKeys hold the same rule for digitalcredential.
//
// Reference: https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1
const (
	ReasonSuperseded    = "superseded"
	ReasonKeyCompromise = "keyCompromise"
)

// IsHardRevocationReason reports whether reason is keyCompromise, compared as
// written. WithAcceptRevokedKeys does not take it, and such a key is
// never picked to sign with, even with no revoked time.
func IsHardRevocationReason(reason string) bool {
	return reason == ReasonKeyCompromise
}

// isLost reports whether vm says its key is lost, at any time: keyCompromise,
// or a revoked time, past or future, with no reason. It is a statement about the
// key, so a method that publishes the same key in another form is judged by it
// when a key to sign with is chosen. Any other reason retires the method and
// says nothing against the key.
func isLost(vm *VerificationMethodEntry) bool {
	return IsHardRevocationReason(vm.RevocationReason) || vm.Revoked != nil && vm.RevocationReason == ""
}

// usableToVerifyAt refuses vm as the key of a proof verified at now, when accept
// does; a nil accept is the default, neither revoked nor expired at now. A
// revocation is reported first and wraps ErrKeyRevoked, as when signing.
//
// KeyInfo reads the zero time as no time at all, while 0001-01-01T00:00:00Z is
// a dateTimeStamp a document may state. A method stating it is refused without
// asking accept, as the digitalcredential resolver drops it (didresolver
// keyInfo), before KeyInfo could show it as a key in force.
func (vm *VerificationMethodEntry) usableToVerifyAt(now time.Time, accept didresolver.AcceptKeyFunc) error {
	k := didresolver.KeyInfo{ID: vm.ID, RevocationReason: vm.RevocationReason, At: now}
	stated := true
	if vm.Revoked != nil {
		k.Revoked = *vm.Revoked
		stated = !k.Revoked.IsZero()
	}
	if vm.Expires != nil {
		k.Expires = *vm.Expires
		stated = stated && !k.Expires.IsZero()
	}
	ask := accept
	if ask == nil {
		ask = acceptInForce
	}
	switch {
	case stated && ask(k):
		return nil
	case vm.Revoked != nil && !now.Before(*vm.Revoked):
		return vm.revokedError(now, accept == nil)
	case vm.ExpiredAt(now):
		return vm.RequireNotExpiredAt(now)
	}
	return fmt.Errorf("verification method %q is in force and refused by the verifier's own rule (WithAcceptKey)", errtext.Clip(vm.ID))
}

// acceptInForce is didresolver.DefaultAcceptKey asked without the reason: a
// digitalcredential release before AcceptRevokedKeys made that function
// keep a key revoked for some, and this module may be built with one.
func acceptInForce(k didresolver.KeyInfo) bool {
	k.RevocationReason = ""
	return didresolver.DefaultAcceptKey(k)
}

// revokedError names vm, its revoked time and its reason, if any. Under the
// default rule it names the option too, when the reason is one that
// WithAcceptRevokedKeys takes and vm would then verify at now: not for a key that
// has also expired. For the zero time it blames no rule, since none was asked.
// The reason comes from a resolved document, so it is clipped.
func (vm *VerificationMethodEntry) revokedError(now time.Time, byDefault bool) error {
	text := fmt.Sprintf("verification method %q was revoked at %s", errtext.Clip(vm.ID), vm.Revoked.UTC().Format(time.RFC3339Nano))
	if vm.RevocationReason != "" {
		text += fmt.Sprintf(" as %q", errtext.Clip(vm.RevocationReason))
	}
	switch {
	case vm.ExpiredAt(now):
		text += " and expired at " + vm.Expires.UTC().Format(time.RFC3339Nano)
	case !byDefault && !vm.Revoked.IsZero():
		text += ", and the rule the verifier's options set does not accept it"
	case !isLost(vm) && !vm.Revoked.IsZero():
		text += ", which Verify refuses unless WithAcceptRevokedKeys names the reason or WithAcceptKey accepts the key"
	}
	return fmt.Errorf("%s: %w", text, ErrKeyRevoked)
}

// RequireUsableToVerify runs the key checks a verifier makes once a proof's
// signature holds, at the current time. accept decides, over the revoked and
// the expires of vm both, as didresolver.Config.AcceptKey does for
// digitalcredential; it is asked for a key in force too. nil accepts a key until
// its revoked or expires time (CID 1.0 §2.2), whatever the reason. A method whose
// revoked or expires is the zero time is refused without asking. The
// embedded-proof, the JWT and the COSE verifiers all call it, so they hold a key
// to one rule. The error wraps ErrKeyRevoked when vm is revoked by now.
func (vm *VerificationMethodEntry) RequireUsableToVerify(accept didresolver.AcceptKeyFunc) error {
	return vm.usableToVerifyAt(time.Now(), accept)
}

// signableAt refuses vm as a key to sign with at now: it has a revoked time,
// past or future, it carries a hard reason, with or without a revoked time, or
// it has expired. A key whose revocation is announced is never picked to sign
// with, so whether what it signs verifies never turns on the verifier reading a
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
