package verificationmethod

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// ResolveVerificationMethodURLForKey resolves did and returns the URL of the
// verification method to sign with for a key of the given kind: the latest VM
// listed for purpose whose key matches kind, so it suits the signer's
// cryptosuite, and that may sign now (see SelectDefaultSigningVM). When no
// matching key may sign, the error reads "no active" and wraps the latest
// matching key's, so it wraps ErrKeyRevoked when that key was revoked or
// carries a hard reason.
func ResolveVerificationMethodURLForKey(ctx context.Context, did, purpose string, kind KeyKind, resolver ResolverProvider) (string, error) {
	if resolver == nil {
		return "", fmt.Errorf("document resolver is not configured")
	}
	doc, err := resolver.ResolveDocument(ctx, did)
	if err != nil {
		return "", fmt.Errorf("failed to resolve DID %q: %w", errtext.Clip(did), err)
	}
	if err := RequireDocumentOf(doc, did); err != nil {
		return "", err
	}
	vm, err := SelectLatestActiveVMForKey(doc, purpose, kind)
	if err != nil {
		return "", err
	}
	return vm.ID, nil
}

// ResolveSigningVM resolves the DID document and returns the verification method
// to sign with: the pinned kid when given, otherwise SelectDefaultSigningVM
// (the only VM, or the latest one listed for purpose that may sign now,
// skipping JsonWebKey VMs while another may). Without a pinned kid, JsonWebKey
// VMs are skipped so that adding one does not silently move every un-pinned
// signature to the new key; conformant VC JOSE callers that target the JWK
// method pin the kid explicitly (e.g. #key-3). The returned entry lets the
// caller read the key type and pick the cryptosuite. Its key material is not
// parsed here: read it with ECPubFromVM before signing, as the SDK's signing
// entries do, so a key the verifier refuses is not signed with.
func ResolveSigningVM(ctx context.Context, did, purpose, pinnedKid string, resolver ResolverProvider) (*VerificationMethodEntry, string, error) {
	if resolver == nil {
		return nil, "", fmt.Errorf("document resolver is not configured")
	}

	url := NormalizeVerificationMethodURL(did, pinnedKid)
	vmDID := didFromVMURL(url)
	if vmDID == "" {
		vmDID = did
	}

	doc, err := resolver.ResolveDocument(ctx, vmDID)
	if err != nil {
		return nil, "", fmt.Errorf("failed to resolve DID %q: %w", errtext.Clip(vmDID), err)
	}
	if err := RequireDocumentOf(doc, vmDID); err != nil {
		return nil, "", err
	}

	var vm *VerificationMethodEntry
	if pinnedKid == "" {
		vm, err = SelectDefaultSigningVM(doc, purpose)
	} else {
		vm, err = doc.MethodFor(purpose, url)
	}
	if err != nil {
		return nil, "", err
	}

	// CID 1.0 §3.3, as every verify route checks it: a key signed with here
	// must belong to the DID it signs for, or the proof fails at the verifier.
	if err := RequireController(doc, vm); err != nil {
		return nil, "", err
	}
	if err := vm.signableAt(time.Now()); err != nil {
		return nil, "", err
	}
	if err := EnsureVMAuthorizedForPurpose(doc, vm.ID, purpose); err != nil {
		return nil, "", err
	}

	return vm, vm.ID, nil
}

// didFromVMURL returns the DID prefix of a verification method URL
// ("did:x:y#key-1" → "did:x:y"); empty when url is not a DID URL.
func didFromVMURL(url string) string {
	if !strings.HasPrefix(url, "did:") {
		return ""
	}
	if i := strings.IndexByte(url, '#'); i > 0 {
		return url[:i]
	}
	return url
}

// NormalizeVerificationMethodURL turns a caller-supplied kid into a full
// "did#fragment" URL. Accepts three input forms:
//   - "did:example:123#key-1"  → returned as-is (already full URL)
//   - "#key-1"                  → "<did>#key-1"
//   - "key-1"                   → "<did>#key-1"
func NormalizeVerificationMethodURL(did, kid string) string {
	if kid == "" {
		return ""
	}
	if strings.HasPrefix(kid, "did:") {
		return kid
	}
	if strings.HasPrefix(kid, "#") {
		return did + kid
	}
	return did + "#" + kid
}
