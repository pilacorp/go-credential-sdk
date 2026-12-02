package verificationmethod

import (
	"crypto/elliptic"
	"fmt"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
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

// vmMatchesKind reports whether a verification method holds a key of the given
// kind, matched explicitly on its key material.
func vmMatchesKind(vm *VerificationMethodEntry, kind KeyKind) bool {
	switch kind {
	case KeyRSA:
		return VMIsRSA(vm)
	case KeyP256:
		return VMIsP256(vm)
	case KeySecp256k1:
		return VMIsSecp256k1(vm)
	default:
		return false
	}
}

// SelectLatestActiveVMForPurpose picks the active verification method that
// holds the given purpose ("authentication" or "assertionMethod") and has
// the highest sequential `#key-N` index in the relationship array.
func SelectLatestActiveVMForPurpose(doc *DIDDocument, purpose string) (*VerificationMethodEntry, error) {
	vm, err := selectLatestActiveVM(doc, purpose, nil)
	if err != nil {
		return nil, err
	}
	if vm == nil {
		return nil, fmt.Errorf("no active verification method for purpose %q on DID %q", purpose, errtext.Clip(doc.ID))
	}
	return vm, nil
}

// SelectLatestActiveVMForKey is like SelectLatestActiveVMForPurpose but only
// considers verification methods holding a key of the given kind — so an RSA
// signer never binds its proof to a secp256k1 VM (or vice versa) on a DID with
// keys of several kinds in the same relationship array.
func SelectLatestActiveVMForKey(doc *DIDDocument, purpose string, kind KeyKind) (*VerificationMethodEntry, error) {
	vm, err := selectLatestActiveVM(doc, purpose, func(vm *VerificationMethodEntry) bool {
		return vmMatchesKind(vm, kind)
	})
	if err != nil {
		return nil, err
	}
	if vm == nil {
		return nil, fmt.Errorf("no active %s verification method for purpose %q on DID %q", kind, purpose, errtext.Clip(doc.ID))
	}
	return vm, nil
}

// selectLatestActiveVM returns the active VM with the highest sequential
// `#key-N` index that satisfies match (match == nil accepts any). Returns
// (nil, nil) when none match.
func selectLatestActiveVM(doc *DIDDocument, purpose string, match func(*VerificationMethodEntry) bool) (*VerificationMethodEntry, error) {
	if doc == nil {
		return nil, fmt.Errorf("did document is nil")
	}

	var purposeArr []string
	switch purpose {
	case "authentication":
		purposeArr = doc.Authentication
	case "assertionMethod":
		purposeArr = doc.AssertionMethod
	default:
		return nil, fmt.Errorf("unsupported purpose: %q", errtext.Clip(purpose))
	}

	if len(purposeArr) == 0 {
		return nil, fmt.Errorf("no verification methods listed for purpose %q on DID %q", purpose, errtext.Clip(doc.ID))
	}

	// A method the relationship embeds stands for its id there, in place of
	// the one verificationMethod lists under that id (DIDDocument godoc).
	embedded := doc.embeddedFor(purpose)
	candidates := make([]*VerificationMethodEntry, 0, len(doc.VerificationMethod)+len(embedded))
	embeddedIDs := make(map[string]bool, len(embedded))
	for i := range embedded {
		candidates = append(candidates, &embedded[i])
		embeddedIDs[embedded[i].ID] = true
	}
	// An entry written relative ("#k1") is left out when another entry is
	// written as its absolute id, as FindVerificationMethod reads them.
	written := make(map[string]bool, len(doc.VerificationMethod))
	for i := range doc.VerificationMethod {
		written[doc.VerificationMethod[i].ID] = true
	}
	for i := range doc.VerificationMethod {
		vm := doc.listedMethod(i)
		if embeddedIDs[vm.ID] || vm.ID != doc.VerificationMethod[i].ID && written[vm.ID] {
			continue
		}
		candidates = append(candidates, vm)
	}

	// The relationship's references as a set of absolute ids, read the way
	// idInPurposeArray reads them, so each candidate (whose id is absolute)
	// costs one lookup, not a scan of the list.
	listed := make(map[string]bool, len(purposeArr))
	for _, ref := range purposeArr {
		listed[documentID(doc.ID, ref)] = true
	}
	inList := func(vmID string) bool { return listed[vmID] }

	var bestVM *VerificationMethodEntry
	bestN := -1
	now := time.Now()
	for _, vm := range candidates {
		if vm.Revoked != nil {
			continue
		}
		if vm.ExpiredAt(now) {
			continue
		}
		if !inList(vm.ID) {
			continue
		}
		if match != nil && !match(vm) {
			continue
		}
		n, ok := parseSequentialFragment(vm.ID, doc.ID)
		if !ok {
			n = 0
		}
		// Higher #key-N wins. Tie (e.g. VMs without a sequential fragment, all
		// n=0) breaks on the lexicographically larger ID so selection is
		// deterministic regardless of the resolver's slice ordering.
		if n > bestN || (n == bestN && bestVM != nil && vm.ID > bestVM.ID) {
			bestN = n
			bestVM = vm
		}
	}

	return bestVM, nil
}

// SelectDefaultSigningVM picks the verification method to sign with when the
// caller pins none: the only VM when the document has exactly one, otherwise
// the latest active VM for purpose (see SelectLatestActiveVMForPurpose).
func SelectDefaultSigningVM(doc *DIDDocument, purpose string) (*VerificationMethodEntry, error) {
	if doc == nil {
		return nil, fmt.Errorf("did document is nil")
	}
	if len(doc.VerificationMethod) == 1 && len(doc.embeddedFor(purpose)) == 0 {
		return doc.listedMethod(0), nil
	}
	return SelectLatestActiveVMForPurpose(doc, purpose)
}

// SelectVMForPurpose chooses a verification method from a resolved DID
// Document, preferring an explicit kid when provided.
//
//   - kid empty (legacy tokens) → fall back to SelectLatestActiveVMForPurpose.
//   - kid non-empty → look up by id (full URL "did:...#key-1", "#key-1", or
//     bare "key-1"); the returned VM may be revoked. Apply revocation timing
//     and purpose authorization checks separately at the verifier.
func SelectVMForPurpose(doc *DIDDocument, purpose, kid string) (*VerificationMethodEntry, error) {
	if kid == "" {
		return SelectLatestActiveVMForPurpose(doc, purpose)
	}
	if doc == nil {
		return nil, fmt.Errorf("did document is nil")
	}

	vm, err := doc.MethodFor(purpose, NormalizeVerificationMethodURL(doc.ID, kid))
	if err != nil {
		return nil, fmt.Errorf("verification method %q not found in DID %q document", errtext.Clip(kid), errtext.Clip(doc.ID))
	}
	return vm, nil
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
		return fmt.Errorf("verification method %q is not granted purpose %q on DID %q", errtext.Clip(vmID), purpose, errtext.Clip(doc.ID))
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
