package didcore

import (
	"crypto/ecdsa"

	"github.com/pilacorp/go-credential-sdk/didcore/internal/eckey"
)

// jsonWebKeyType is the type of a method that carries its key as publicKeyJwk
// (CID 1.0 §2.2.3).
const jsonWebKeyType = "JsonWebKey"

// keyForms answers, for one document and one purpose, which methods publish a
// key that another method publishes as well, and in what state the other one
// is. A document may list one key as publicKeyHex and again as a JsonWebKey,
// and each method carries its own revocation.
type keyForms struct {
	// repeated holds the keys a signable method listed for the purpose
	// publishes in another form than a JsonWebKey.
	repeated map[string]bool
	// lost holds the keys a method anywhere in the document reports lost.
	lost map[string]bool
}

// newKeyForms reads the forms of doc; signable are the methods listed for the
// purpose that can sign (signableVMs).
func newKeyForms(doc *DIDDocument, signable []*VerificationMethodEntry) keyForms {
	forms := keyForms{repeated: map[string]bool{}, lost: map[string]bool{}}
	for _, vm := range signable {
		if isJWKMethod(vm) {
			continue
		}
		if key, ok := keyName(vm); ok {
			forms.repeated[key] = true
		}
	}

	report := func(vm *VerificationMethodEntry) {
		if !isLost(vm) {
			return
		}
		if key, ok := keyName(vm); ok {
			forms.lost[key] = true
		}
	}
	for i := range doc.VerificationMethod {
		report(doc.listedMethod(i))
	}
	for _, purpose := range []string{"authentication", "assertionMethod"} {
		embedded := doc.embeddedFor(purpose)
		for i := range embedded {
			report(&embedded[i])
		}
	}
	return forms
}

// isRepeat reports whether vm is a JsonWebKey whose key another form, able to
// sign for the same purpose, publishes too.
func (f keyForms) isRepeat(vm *VerificationMethodEntry) bool {
	if !isJWKMethod(vm) {
		return false
	}
	key, ok := keyName(vm)
	return ok && f.repeated[key]
}

// isCompromised reports whether a method of the document reports the key of vm
// lost. vm itself never does: it is active, and signableAt refuses every method
// isLost accepts. It can still be another definition of the same id.
func (f keyForms) isCompromised(vm *VerificationMethodEntry) bool {
	if len(f.lost) == 0 {
		return false
	}
	key, ok := keyName(vm)
	return ok && f.lost[key]
}

// pick returns the latest of usable that is neither a repeat nor compromised,
// or, when there is none, the latest that is not a repeat: a key lost in one
// form is used in its other form only when nothing else is left. It returns nil
// only for no usable method, because the method a repeat repeats is itself
// usable and no repeat.
func (f keyForms) pick(doc *DIDDocument, usable []*VerificationMethodEntry) *VerificationMethodEntry {
	first := filterVMs(usable, func(vm *VerificationMethodEntry) bool { return !f.isRepeat(vm) })
	safe := filterVMs(first, func(vm *VerificationMethodEntry) bool { return !f.isCompromised(vm) })
	if vm := latestVM(doc, safe); vm != nil {
		return vm
	}
	return latestVM(doc, first)
}

// keyName names the key vm holds, the same for every encoding of it and
// whichever library read it: the SEC 1 uncompressed point, 0x04 || X || Y. Two
// keys of different curves cannot share a name, because a point is on exactly
// one of the curves this SDK reads — secp256k1 and P-256 write the same 65
// bytes, but no pair of coordinates satisfies both curve equations.
//
// Curve.Params().Name is not part of it: it is "" for go-ethereum's secp256k1
// built with cgo and "secp256k1" without, and this SDK reads keys through
// decred, go-ethereum and btcec, so the name of one key would depend on who
// read it. It returns false for a key ECPubFromVM cannot read, which equals no
// other.
func keyName(vm *VerificationMethodEntry) (string, bool) {
	pub, err := ECPubFromVM(vm)
	if err != nil {
		return "", false
	}
	return nameOfKey(pub)
}

// nameOfKey is keyName once the key is read, so a test can hand it the same
// point on each library's Curve value and see one name.
func nameOfKey(pub *ecdsa.PublicKey) (string, bool) {
	point, err := eckey.UncompressedBytes(pub)
	if err != nil {
		return "", false
	}
	return string(point), true
}

// isJWKMethod reports whether vm is a JsonWebKey with publicKeyJwk as its only
// key material: the type and property VC-JOSE-COSE §4.2 requires of a method
// used with it, and the single material property CID 1.0 §2.2.1 requires.
func isJWKMethod(vm *VerificationMethodEntry) bool {
	return vm.Type == jsonWebKeyType && vm.PublicKeyJwk != nil && vm.PublicKeyHex == "" && vm.PublicKeyMultibase == ""
}
