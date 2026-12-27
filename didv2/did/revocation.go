package did

import (
	"maps"
	"time"
)

// revocation is the revoked time and the reason every method of one key gets.
type revocation struct {
	at     time.Time
	reason string
}

// join returns the revocation a key gets when one form of it has r and another
// has o: the earliest time with the hardest reason. Between two reasons of equal
// hardness it is the reason of the earlier one, and at equal times the one that
// sorts first. No form is weakened: its time never moves later (CID 1.0 §2.2: it
// must not be used from that time on), and a reason verifiers cannot name in
// WithAcceptRevokedKeys never becomes one that they can.
func (r revocation) join(o revocation) revocation {
	if o.at.Before(r.at) || o.at.Equal(r.at) && o.reason < r.reason {
		r, o = o, r
	}
	if hardness(o.reason) > hardness(r.reason) {
		r.reason = o.reason
	}

	return r
}

// hardness orders reasons by how the verifiers of go-credential-sdk read them.
// The rule is that of didresolver.AcceptRevokedKeys, in module
// digitalcredential: a revoked key verifies nothing, and a verifier may name any
// reason but keyCompromise and none as an exception.
func hardness(reason string) int {
	switch reason {
	case reasonKeyCompromise:
		return 2
	case "":
		return 1
	default:
		return 0
	}
}

// utcSeconds returns t in the form this package writes a caller's time: UTC and
// whole seconds, the form DID Core 1.0 §6.2.1 gives a datetime. A time already in
// the document keeps its form, also when it is copied to another method.
func utcSeconds(t time.Time) time.Time {
	return t.UTC().Truncate(time.Second)
}

// revokedTime returns the time to write for a revokedAt argument, whose zero
// value is now.
func revokedTime(t time.Time) time.Time {
	if t.IsZero() {
		t = time.Now()
	}

	return utcSeconds(t)
}

// ownMethod returns vm, a method a caller passes in, as a document keeps it: with
// its revoked time in the form of utcSeconds, and sharing nothing with vm, which a
// generator's config uses for every document it makes. A zero time stays zero: it
// is a revocation the caller set, not a request for now.
func ownMethod(vm VerificationMethod) VerificationMethod {
	vm.PublicKeyJwk = maps.Clone(vm.PublicKeyJwk)
	if vm.Revoked != nil {
		at := utcSeconds(*vm.Revoked)
		vm.Revoked = &at
	}

	return vm
}

// revocationFor returns the revocation that revoking a key for reason at the
// time at gives every method of held, the methods that hold the key. It returns
// false when all of them have it already.
func revocationFor(held []VerificationMethod, reason string, at, now time.Time) (revocation, bool) {
	var joined *revocation
	for _, vm := range held {
		if vm.Revoked == nil {
			continue
		}
		r := revocation{*vm.Revoked, vm.RevocationReason}
		if joined != nil {
			r = joined.join(r)
		}
		joined = &r
	}
	if joined == nil {
		return revocation{at, reason}, true
	}

	want := *joined
	if reason == reasonKeyCompromise {
		want.reason = reason
		// Verifiers accept the key until a time still ahead, and it has leaked.
		if want.at.After(now) && at.Before(want.at) {
			want.at = at
		}
	}
	for _, vm := range held {
		if vm.Revoked == nil || !vm.Revoked.Equal(want.at) || vm.RevocationReason != want.reason {
			return want, true
		}
	}

	return want, false
}

// setRevocation gives r to every method in held. cidContext is appended for a
// publicKeyHex method too, as released documents have it.
func (doc *DIDDocument) setRevocation(held []int, r revocation) {
	for _, i := range held {
		at := r.at // one copy each: a caller that edits one method leaves the others alone
		doc.VerificationMethod[i].Revoked = &at
		doc.VerificationMethod[i].RevocationReason = r.reason
		doc.ensureContext(methodContext(&doc.VerificationMethod[i]))
	}
	doc.ensureContext(cidContext)
}
