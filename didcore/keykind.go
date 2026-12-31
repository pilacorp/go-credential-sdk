package didcore

import (
	"crypto/elliptic"
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/didcore/internal/errtext"
)

// KeyKind identifies the key type a verification method holds, so VM selection
// can match the signer's key.
type KeyKind int

const (
	KeySecp256k1 KeyKind = iota
	KeyRSA
	KeyP256
)

func (k KeyKind) String() string {
	switch k {
	case KeySecp256k1:
		return "secp256k1"
	case KeyRSA:
		return "RSA"
	case KeyP256:
		return "P-256"
	default:
		return "unknown"
	}
}

// VMIsRSA reports whether vm holds an RSA JWK. A nil vm holds no key.
func VMIsRSA(vm *VerificationMethodEntry) bool {
	return vm != nil && vm.PublicKeyJwk != nil && vm.PublicKeyJwk.Kty == "RSA"
}

// VMIsP256 matches an EC P-256 JWK or a P-256 Multikey. A nil vm holds no key.
func VMIsP256(vm *VerificationMethodEntry) bool {
	if vm == nil {
		return false
	}
	if vm.PublicKeyJwk != nil {
		return vm.PublicKeyJwk.Kty == "EC" && vm.PublicKeyJwk.Crv == "P-256"
	}
	if vm.PublicKeyMultibase != "" {
		pub, err := ECPubFromMultibase(vm.PublicKeyMultibase)
		return err == nil && pub.Curve == elliptic.P256()
	}
	return false
}

// VMIsSecp256k1 matches an EC secp256k1 JWK or a publicKeyHex (the
// EcdsaSecp256k1VerificationKey2019 representation). P-256 keys never use
// publicKeyHex.
func VMIsSecp256k1(vm *VerificationMethodEntry) bool {
	if vm == nil {
		return false
	}
	if vm.PublicKeyJwk != nil {
		return vm.PublicKeyJwk.Kty == "EC" && vm.PublicKeyJwk.Crv == "secp256k1"
	}
	return vm.PublicKeyHex != ""
}

// VMKeyKind reports the key kind a verification method holds, and whether it was
// recognized. Signing uses it to pick the cryptosuite from the bound key. A nil
// vm is reported as unrecognized rather than panicking.
func VMKeyKind(vm *VerificationMethodEntry) (KeyKind, bool) {
	if vm == nil {
		return KeySecp256k1, false
	}
	switch {
	case VMIsSecp256k1(vm):
		return KeySecp256k1, true
	case VMIsP256(vm):
		return KeyP256, true
	case VMIsRSA(vm):
		return KeyRSA, true
	default:
		return KeySecp256k1, false
	}
}

// idInPurposeArray reports whether vmID appears in the relationship array.
// vmID and each reference are read absolute against did ("#k1" as did#k1),
// as FindVerificationMethod reads them, so either spelling on either side
// names one method.
func idInPurposeArray(vmID, did string, arr []string) bool {
	want := documentID(did, vmID)
	for _, ref := range arr {
		if documentID(did, ref) == want {
			return true
		}
	}
	return false
}

// EnsureVMAuthorizedForPurpose mirrors the verifier's strict purpose check on
// the signing side: the VM must appear in the DID document's relationship array
// for purpose. Used when a kid is pinned (which otherwise bypasses the
// purpose-filtered selection), so a signer can't bind a proof to a key that the
// verifier would reject for that purpose.
func EnsureVMAuthorizedForPurpose(doc *DIDDocument, vmID, purpose string) error {
	if doc == nil {
		return fmt.Errorf("did document is nil")
	}
	var arr []string
	switch purpose {
	case "authentication":
		arr = doc.Authentication
	case "assertionMethod":
		arr = doc.AssertionMethod
	default:
		return fmt.Errorf("unsupported purpose %q", errtext.Clip(purpose))
	}
	if !idInPurposeArray(vmID, doc.ID, arr) {
		return fmt.Errorf("verification method %q is not granted purpose %q on DID %q: %w", errtext.Clip(vmID), purpose, errtext.Clip(doc.ID), ErrMethodNotFound)
	}
	return nil
}

// parseSequentialFragment extracts N from a VM id of the form "<did>#key-N".
// Returns (0, false) for ids that do not follow the convention.
func parseSequentialFragment(vmID, did string) (int, bool) {
	prefix := did + "#key-"
	if !strings.HasPrefix(vmID, prefix) {
		return 0, false
	}
	var n int
	if _, err := fmt.Sscanf(vmID[len(prefix):], "%d", &n); err != nil {
		return 0, false
	}
	return n, true
}
