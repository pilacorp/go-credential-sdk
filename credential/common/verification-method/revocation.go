package verificationmethod

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vmurl"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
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
		ask = didresolver.DefaultAcceptKey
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
// the expires of the key both, as didresolver.Config.AcceptKey does for
// digitalcredential; it is asked for a key in force too. nil accepts a key until
// its revoked or expires time (CID 1.0 §2.2), whatever the reason. A method whose
// revoked or expires is the zero time is refused without asking. The
// embedded-proof, the JWT and the COSE verifiers all call it, so they hold a key
// to one rule. The error wraps ErrKeyRevoked when one
// of the entries that count is refused as revoked, also when another has expired.
// url names the key the proof uses, as MethodFor reads it with purpose: its entry is the one MethodFor gives. When d lists
// url under purpose and holds no method for it, another document defines the key, and the revoked entries d has of it
// alone count. An url that d does not hold or list is an error that wraps ErrMethodNotFound.
// A revoked time counts in any entry of its id. An expires counts
// in the entry used and in verificationMethod, which defines the key, and not in another relationship, unless that
// entry is revoked too: accept is asked about each entry that counts, with both of its times. CID 1.0
// does not say which of two entries that disagree holds; this rule is the SDK's own.
func (d *DIDDocument) RequireUsableToVerify(purpose, url string, accept didresolver.AcceptKeyFunc) error {
	if d == nil {
		return fmt.Errorf("%w: the DID document is nil", jose.ErrInvalidArgument)
	}
	vm, err := d.MethodFor(purpose, url)
	if errors.Is(err, ErrMethodNotFound) && idInPurposeArray(url, d.ID, d.relationship(purpose)) {
		vm, err = nil, nil
	}
	if err != nil {
		return err
	}
	now := time.Now()
	return d.judge(vmurl.At(d.ID).Resolve(url), vm, now, func(vm *VerificationMethodEntry) bool { return vm.Revoked != nil && !vm.Revoked.After(now) },
		func(vm *VerificationMethodEntry) error { return vm.usableToVerifyAt(now, accept) })
}

// signableAt is VerificationMethodEntry.signableAt for vm, an entry of d, each other entry
// of its id that says it is revoked, and one verificationMethod lists as expired.
func (d *DIDDocument) signableAt(vm *VerificationMethodEntry, now time.Time) error {
	return d.judge(vm.ID, vm, now, (*VerificationMethodEntry).saysRevoked, func(vm *VerificationMethodEntry) error { return vm.signableAt(now) })
}

// judge applies rule to vm, when that is not nil, then to each other entry of id that is revoked, or that
// verificationMethod lists and is expired at now. It runs per signature and per key of
// didkeys, so it compares times first and builds no id.
func (d *DIDDocument) judge(id string, vm *VerificationMethodEntry, now time.Time, revoked func(*VerificationMethodEntry) bool, rule func(*VerificationMethodEntry) error) error {
	name := vmurl.At(d.ID).Name(id)
	id = name.URL
	state := func(vm *VerificationMethodEntry) VerificationMethodEntry {
		return VerificationMethodEntry{ID: id, Expires: vm.Expires, Revoked: vm.Revoked, RevocationReason: vm.RevocationReason}
	} // all that rule reads
	var self VerificationMethodEntry
	var held error // returned when no revoked entry refuses: a revoked key must read as revoked
	if vm != nil {
		self = state(vm)
		held = rule(&self)
	}
	if errors.Is(held, ErrKeyRevoked) {
		return held
	}
	lists := [][]VerificationMethodEntry{d.VerificationMethod}
	for _, form := range name.Forms() {
		lists = append(lists, d.elsewhere[form])
		for _, purpose := range []string{"authentication", "assertionMethod"} {
			if other, ok := d.embedded[purpose].get(form); ok && revoked(&other.VerificationMethodEntry) && stillLists(d.relationship(purpose), other.at, name) {
				other.ID = id // the key gives it: d.ID may have been edited since
				lists = append(lists, []VerificationMethodEntry{other.VerificationMethodEntry})
			}
		}
	}
	for n, vms := range lists {
		for i := range vms {
			counts := revoked(&vms[i]) || held == nil && n == 0 && vms[i].ExpiredAt(now) // lists[0] is verificationMethod
			if !counts || !name.Is(vms[i].ID) {
				continue
			}
			other := state(&vms[i])
			if reflect.DeepEqual(&other, &self) {
				continue
			}
			if err := rule(&other); err != nil {
				if !revoked(&other) {
					held = fmt.Errorf("verificationMethod of the DID document lists verification method %q as expired, which holds under every relationship: %w", errtext.Clip(id), err)
					continue
				}
				if other.Revoked != nil && other.Revoked.IsZero() || other.Expires != nil && other.Expires.IsZero() {
					err = fmt.Errorf("its revoked or expires is not a time this SDK can use (revocationReason %q): %w", errtext.Clip(other.RevocationReason), ErrKeyRevoked)
				}
				return fmt.Errorf("another entry of verification method %q in the DID document revokes it: %w", errtext.Clip(id), err)
			}
		}
	}
	return held
}

// stillLists reports whether list, which a caller may have edited, names name. at is where it was read.
func stillLists(list []string, at int, name vmurl.Name) bool {
	return at < len(list) && name.Is(list[at]) || slices.ContainsFunc(list, name.Is)
}

// signableForAll is signableAt for many methods of d: each is judged beside the revoked entries of its own id
// and the expired ones of verificationMethod, which is read once.
func (d *DIDDocument) signableForAll(now time.Time) func(vm *VerificationMethodEntry) error {
	base := vmurl.At(d.ID)
	ended := map[string][]VerificationMethodEntry{} // by Short
	for _, vm := range d.VerificationMethod {
		if !vm.saysRevoked() && !vm.ExpiredAt(now) {
			continue
		}
		// One ended entry refuses its id, so a second one that is only expired adds time and no answer.
		if id := base.Short(vm.ID); vm.saysRevoked() || len(ended[id]) == 0 {
			ended[id] = append(ended[id], vm)
		}
	}
	return func(vm *VerificationMethodEntry) error {
		one := *d
		one.VerificationMethod = ended[base.Short(vm.ID)]
		return one.signableAt(vm, now)
	}
}

// saysRevoked reports whether vm says it is revoked, at any time or as keyCompromise.
func (vm *VerificationMethodEntry) saysRevoked() bool {
	return vm.Revoked != nil || IsHardRevocationReason(vm.RevocationReason)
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
