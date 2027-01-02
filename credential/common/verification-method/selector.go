package verificationmethod

import (
	"crypto/elliptic"
	"fmt"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vmurl"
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

// SelectLatestActiveVMForPurpose picks, among the active verification methods
// listed for purpose ("authentication" or "assertionMethod"), the one with the
// highest sequential `#key-N` index, by the preference of SelectDefaultSigningVM:
// it passes over a JsonWebKey whose key another listed method that can sign
// publishes in another form, and takes a key that a method of verificationMethod, authentication or assertionMethod reports lost
// only when nothing else is active. A method without a fragment in its id is not put last.
// Active means the method may sign now: the DID is not deactivated
// (RequireDocumentOf says how that is read), and the method has no revoked
// time, a future one included, and no hard reason (keyCompromise) in any entry of its id, and is not
// expired, in the entry read or in verificationMethod. It may still hold a key the
// SDK cannot sign with, such as RSA, or name a controller other than the
// document's DID, and then no proof made with it verifies.
//
// A deactivated DID is refused first, with ErrDIDNotFound. When no listed method
// is active, the error reads "no active verification method" and wraps the
// latest listed one's refusal, so it wraps ErrKeyRevoked when that key was
// revoked or carries a hard reason. A selected path that names two different
// methods returns ErrInvalidDocument.
func SelectLatestActiveVMForPurpose(doc *DIDDocument, purpose string) (*VerificationMethodEntry, error) {
	return latestActiveVM(doc, purpose, "", nil, time.Now())
}

// SelectLatestActiveVMForKey is like SelectLatestActiveVMForPurpose but only
// considers verification methods holding a key of the given kind — so an RSA
// signer never binds its proof to a secp256k1 VM (or vice versa) on a DID with
// keys of several kinds in the same relationship array. A method of another
// kind is never returned.
func SelectLatestActiveVMForKey(doc *DIDDocument, purpose string, kind KeyKind) (*VerificationMethodEntry, error) {
	return latestActiveVM(doc, purpose, kind.String(), func(vm *VerificationMethodEntry) bool {
		return vmMatchesKind(vm, kind)
	}, time.Now())
}

// purposeMethods returns the methods purpose lists, those it embeds included,
// each with its absolute id.
func purposeMethods(doc *DIDDocument, purpose string) ([]*VerificationMethodEntry, error) {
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
		return nil, fmt.Errorf("no verification methods listed for purpose %q on DID %q: %w", purpose, errtext.Clip(doc.ID), ErrMethodNotFound)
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
	base := vmurl.At(doc.ID) // once: it reads the whole id of the document
	for i := range doc.VerificationMethod {
		vm := doc.listedMethod(base, i)
		if embeddedIDs[vm.ID] || vm.ID != doc.VerificationMethod[i].ID && written[vm.ID] {
			continue
		}
		candidates = append(candidates, vm)
	}

	// The relationship's references as a set of absolute ids, read the way
	// idInPurposeArray reads them, so to find a candidate (whose id is absolute)
	// among them costs one lookup, not a scan of the list.
	listed := make(map[string]bool, len(purposeArr))
	for _, ref := range purposeArr {
		listed[base.Resolve(ref)] = true
	}

	return filterVMs(candidates, func(vm *VerificationMethodEntry) bool { return listed[vm.ID] }), nil
}

// filterVMs returns the methods of vms that keep accepts, in their order.
func filterVMs(vms []*VerificationMethodEntry, keep func(*VerificationMethodEntry) bool) []*VerificationMethodEntry {
	var kept []*VerificationMethodEntry
	for _, vm := range vms {
		if keep(vm) {
			kept = append(kept, vm)
		}
	}
	return kept
}

// latestVM returns the method of vms with the highest sequential `#key-N`
// index, or nil when vms is empty. N is the number right after "#key-", so
// "#key-2026-01" counts as 2026; an id without one counts as 0. A tie breaks on
// the lexicographically larger id, so the choice does not depend on the order
// of the resolver's lists.
func latestVM(doc *DIDDocument, vms []*VerificationMethodEntry) *VerificationMethodEntry {
	var best *VerificationMethodEntry
	bestN := 0
	for _, vm := range vms {
		n, _ := parseSequentialFragment(vm.ID, doc.ID) // 0 for another form
		if best == nil || n > bestN || (n == bestN && vm.ID > best.ID) {
			best, bestN = vm, n
		}
	}
	return best
}

// SelectDefaultSigningVM picks the verification method to sign with when the
// caller pins none, for JSON-LD proofs and VC-JWT 1.1. SelectDefaultJOSESigningVM
// is the choice for JOSE and COSE.
//
// It takes the latest method listed for purpose (the highest `#key-N`) that can
// sign: one that may sign now (no revoked time in any entry of its id, a future one included, no
// keyCompromise, not expired), whose controller is the DID, and that holds one
// secp256k1 or P-256 key. It passes over
//   - a JsonWebKey whose key another such method publishes in another form, so
//     publishing a key again as a JsonWebKey does not move these signatures to
//     it; and
//   - a key that a method of verificationMethod, authentication or assertionMethod reports lost (keyCompromise, or
//     revoked with no reason), unless nothing else can sign.
//
// A method whose id has no fragment signs only when no method with one can, since no JSON proof
// can name it, and one with several key members only when no method with one key member and a fragment can.
// Revoke every method that holds a lost key.
//
// So a later JsonWebKey of another key is taken before an older Multikey. VC
// DI-ECDSA §2.1.1 expresses the keys of its suites as Multikey: for a JSON-LD
// proof, pin that method when the document has both.
//
// No standard defines a default; this is SDK policy.
//
// A deactivated DID is refused first, with ErrDIDNotFound. When methods are active but none can sign, it returns the latest active one
// and no error, and signing with it fails for its own reason. When none is
// active, the error reads "no active verification method" and wraps the latest
// listed one's, so it wraps ErrKeyRevoked when that key was revoked or carries a
// hard reason. A document with exactly one method, none embedded, gives that
// method, or its own error when it is not active; purpose is not checked there.
// A selected path that names two different methods returns ErrInvalidDocument.
func SelectDefaultSigningVM(doc *DIDDocument, purpose string) (*VerificationMethodEntry, error) {
	return defaultSigningVM(doc, purpose, false)
}

// SelectDefaultJOSESigningVM is SelectDefaultSigningVM for JOSE and COSE
// (vc+jwt, vp+jwt, vc+sd-jwt, vp+sd-jwt, vc+cose, vp+cose): the latest
// JsonWebKey that can sign and whose key is not reported lost, as SelectDefaultSigningVM reads it,
// one with a fragment in its id before one without; when there is none, what
// SelectDefaultSigningVM gives among the methods that may sign these formats, so a
// JsonWebKey whose key is reported lost signs when no other method may. With a controlled identifier
// document, VC-JOSE-COSE §4.2 requires the type JsonWebKey and the key in
// publicKeyJwk, so a JsonWebKey without a fragment is taken before a method of
// another type with one. So a new key does not sign these formats while an older
// JsonWebKey can, unless it is published as a later JsonWebKey.
//
// A method of another type may sign these formats only from the document of a DID,
// under an id with a fragment. Another one is returned only when no method can sign
// them, and ResolveJOSESigningVM refuses it. Like
// SelectDefaultSigningVM it returns a sole method without checking purpose; call
// EnsureVMAuthorizedForPurpose on the result.
func SelectDefaultJOSESigningVM(doc *DIDDocument, purpose string) (*VerificationMethodEntry, error) {
	return defaultSigningVM(doc, purpose, true)
}

// defaultSigningVM is the body of the two default selectors; jose takes a
// JsonWebKey first, whatever the form of its id, and leaves out a method that may not
// sign a JOSE or COSE token (requireTokenKey).
func defaultSigningVM(doc *DIDDocument, purpose string, jose bool) (*VerificationMethodEntry, error) {
	if doc == nil {
		return nil, fmt.Errorf("did document is nil")
	}
	if err := requireActive(doc); err != nil {
		return nil, err
	}
	now := time.Now()
	if len(doc.VerificationMethod) == 1 && len(doc.embeddedFor(purpose)) == 0 {
		vm := doc.listedMethod(vmurl.At(doc.ID), 0)
		if err := doc.signableAt(vm, now); err != nil {
			return nil, err
		}
		return doc.checkedSelection(purpose, vm)
	}

	active, err := activeVMs(doc, purpose, "", nil, now)
	if err != nil {
		return nil, err
	}
	canSign := func(most int) []*VerificationMethodEntry {
		vms := signableVMs(doc, active, most)
		if jose {
			vms = filterVMs(vms, func(vm *VerificationMethodEntry) bool { return requireTokenKey(doc.ID, vm) == nil })
		}
		return vms
	}
	single := canSign(1)
	signable := namedFirst(single)
	forms := newKeyForms(doc, signable)
	if jose {
		jwks := filterVMs(single, func(vm *VerificationMethodEntry) bool {
			return isJWKMethod(vm) && !forms.isCompromised(vm)
		})
		if jwk := latestVM(doc, namedFirst(jwks)); jwk != nil {
			return doc.checkedSelection(purpose, jwk)
		}
	}
	if len(signable) == 0 || !strings.Contains(signable[0].ID, "#") {
		if several := namedFirst(canSign(3)); len(several) == 0 {
			return doc.checkedSelection(purpose, latestVM(doc, active))
		} else if len(signable) == 0 || strings.Contains(several[0].ID, "#") {
			return doc.checkedSelection(purpose, latestVM(doc, several))
		}
	}

	return doc.checkedSelection(purpose, forms.pick(doc, signable))
}

// checkedSelection checks only the chosen ID. A relative path and its full
// URL must identify the same method, just as in an explicit lookup.
func (d *DIDDocument) checkedSelection(purpose string, vm *VerificationMethodEntry) (*VerificationMethodEntry, error) {
	if vm.ID == "" {
		// RequireController reports a missing ID as ErrMethodNotFound.
		return vm, nil
	}
	if _, err := d.MethodFor(purpose, vm.ID); err != nil {
		return nil, err
	}
	return vm, nil
}

// activeVMs returns, among the methods purpose lists and match accepts (nil
// accepts any), the ones that may sign at now. When none may, the error says no
// active method is left (kind, when not empty, names the key kind asked for)
// and wraps signableAt's error for the latest method match accepts, so a caller
// can tell "every key is revoked" (ErrKeyRevoked) from "no key is listed"
// (ErrMethodNotFound).
func activeVMs(doc *DIDDocument, purpose, kind string, match func(*VerificationMethodEntry) bool, now time.Time) ([]*VerificationMethodEntry, error) {
	if doc == nil {
		return nil, fmt.Errorf("did document is nil")
	}
	if err := requireActive(doc); err != nil {
		return nil, err
	}
	matching, err := purposeMethods(doc, purpose)
	if err != nil {
		return nil, err
	}
	if match != nil {
		matching = filterVMs(matching, match)
	}
	active := filterVMs(matching, func(vm *VerificationMethodEntry) bool { return doc.signableAt(vm, now) == nil })
	if len(active) > 0 {
		return active, nil
	}
	refused := latestVM(doc, matching)
	if refused == nil {
		return nil, fmt.Errorf("%w: %w", errNoActiveVM(doc, purpose, kind), ErrMethodNotFound)
	}
	return nil, fmt.Errorf("%w: %w", errNoActiveVM(doc, purpose, kind), doc.signableAt(refused, now))
}

// signableVMs returns the methods of active, in their order, that the SDK can
// sign with: vm belongs to doc, its key is on secp256k1 or P-256. With most 1, a
// method with several key members is left out because its readers do not agree
// on which one counts. The use, alg and key_ops of a JWK are held to signing on
// secp256k1 only (ECPubFromJWK), so a P-256 key that rules signing out is still
// taken when the document lists it for the purpose.
func signableVMs(doc *DIDDocument, active []*VerificationMethodEntry, most int) []*VerificationMethodEntry {
	return filterVMs(active, func(vm *VerificationMethodEntry) bool {
		members := 0
		for _, present := range []bool{vm.PublicKeyHex != "", vm.PublicKeyMultibase != "", vm.PublicKeyJwk != nil} {
			if present {
				members++
			}
		}
		if members < 1 || members > most || RequireController(doc, vm) != nil {
			return false
		}
		kind, ok := VMKeyKind(vm)
		_, err := ECPubFromVM(vm)
		return ok && err == nil && kind != KeyRSA
	})
}

// namedFirst leaves out an id without a fragment, which verifies on tokens only, unless all are so.
func namedFirst(vms []*VerificationMethodEntry) []*VerificationMethodEntry {
	if named := filterVMs(vms, func(vm *VerificationMethodEntry) bool { return strings.Contains(vm.ID, "#") }); len(named) > 0 {
		return named
	}
	return vms
}

// latestActiveVM returns, among the methods activeVMs finds active, the one
// keyForms.pick prefers.
func latestActiveVM(doc *DIDDocument, purpose, kind string, match func(*VerificationMethodEntry) bool, now time.Time) (*VerificationMethodEntry, error) {
	active, err := activeVMs(doc, purpose, kind, match, now)
	if err != nil {
		return nil, err
	}
	forms := newKeyForms(doc, namedFirst(signableVMs(doc, active, 1)))
	return doc.checkedSelection(purpose, forms.pick(doc, active))
}

// errNoActiveVM reports that no method listed for purpose may be used; kind,
// when not empty, names the key kind the caller asked for.
func errNoActiveVM(doc *DIDDocument, purpose, kind string) error {
	if kind != "" {
		kind += " "
	}
	return fmt.Errorf("no active %sverification method for purpose %q on DID %q", kind, purpose, errtext.Clip(doc.ID))
}

// SelectVMForPurpose chooses a verification method from a resolved DID
// Document. The kid parameter is a signing pin. Do not pass a raw token kid.
// Verify reads "key-1" as a path when iss is present.
//
//   - kid empty (legacy tokens) → fall back to SelectLatestActiveVMForPurpose,
//     which applies the signing rule: it skips a key that verifying could still
//     accept (one with a revoked time still ahead, or revoked for a reason the
//     verifier accepts), and it passes over a JsonWebKey whose
//     key another listed method that can sign publishes in another form. When
//     no listed key may sign, its error wraps the reason the latest listed key
//     was refused: ErrKeyRevoked when that key has a revoked time or the
//     keyCompromise reason, even one a verifier could still accept.
//   - kid non-empty → look up by id (full URL "did:...#key-1", "#key-1", bare
//     "key-1", or another absolute URL). A pin "key-1" selects only "#key-1".
//     Use the full URL for a path. For a bare pin such as "urn:key:1",
//     a fragment takes precedence as described by NormalizeVerificationMethodURL.
//     For lookup by resolved URL, use DIDDocument.MethodFor. The result may
//     be revoked, its DID deactivated, or its controller invalid.
//     To sign, use ResolveSigningVM. A verifier applies RequireDocumentOf, the
//     purpose check and RequireUsableToVerify, which reads each entry of the id.
func SelectVMForPurpose(doc *DIDDocument, purpose, kid string) (*VerificationMethodEntry, error) {
	if kid == "" {
		return SelectLatestActiveVMForPurpose(doc, purpose)
	}
	if doc == nil {
		return nil, fmt.Errorf("did document is nil")
	}

	return doc.methodForPin(purpose, kid, NormalizeVerificationMethodURL(doc.ID, kid))
}

// idInPurposeArray reports whether vmID appears in the relationship array.
// vmID and each reference are read absolute against did ("#k1" as did#k1),
// as FindVerificationMethod reads them, so either spelling on either side
// names one method.
func idInPurposeArray(vmID, did string, arr []string) bool {
	base := vmurl.At(did)
	want := base.Resolve(vmID)
	for _, ref := range arr {
		if base.Is(ref, want) {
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
