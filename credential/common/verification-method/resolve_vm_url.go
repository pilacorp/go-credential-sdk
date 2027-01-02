package verificationmethod

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vmurl"
)

// ResolveVerificationMethodURLForKey resolves did and returns the URL of the
// verification method to sign with for a key of the given kind: the one
// SelectLatestActiveVMForKey picks among the methods listed for purpose whose
// key matches kind, so it suits the signer's cryptosuite. When no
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
// to sign with: the pinned kid when given, otherwise SelectDefaultSigningVM. The
// returned entry lets the caller read the key type and pick the cryptosuite. Its
// key material is not checked here: read it with ECPubFromVM before signing, as
// the SDK's signing entries do, so a key the verifier refuses is not signed with.
// A pinned kid may be the full URL of a key of another DID, to add that party's
// proof to a JSON document; Verify refuses a token of did signed with it unless
// the document of did lists that key for purpose and does not say, by the rule of
// RequireUsableToVerify, that it is revoked or expired, which is not checked here. The URL returned may be any
// absolute URL, with or without a fragment. A proof on a JSON document needs a DID
// URL: check it with DIDFromVerificationMethodURL.
func ResolveSigningVM(ctx context.Context, did, purpose, pinnedKid string, resolver ResolverProvider) (*VerificationMethodEntry, string, error) {
	return resolveSigningVM(ctx, did, purpose, pinnedKid, resolver, SelectDefaultSigningVM)
}

// ResolveJOSESigningVM is ResolveSigningVM for JOSE and COSE: without a pinned
// kid it takes SelectDefaultJOSESigningVM. The method has to be a JsonWebKey with its
// key in publicKeyJwk only (VC-JOSE-COSE §4.2), pinned or not; one of another type is
// returned only when did is a DID and the method is its own, under an id with a
// fragment. A type mismatch wraps ErrMethodNotFound. Signing checks revocation
// before type, while Verify checks type first.
func ResolveJOSESigningVM(ctx context.Context, did, purpose, pinnedKid string, resolver ResolverProvider) (*VerificationMethodEntry, string, error) {
	vm, kid, err := resolveSigningVM(ctx, did, purpose, pinnedKid, resolver, SelectDefaultJOSESigningVM)
	if err != nil {
		return nil, "", err
	}
	if err := requireTokenKey(did, vm); err != nil {
		return nil, "", err
	}
	return vm, kid, nil
}

// resolveSigningVM is the body of the two; choose picks when no kid is pinned.
func resolveSigningVM(ctx context.Context, did, purpose, pinnedKid string, resolver ResolverProvider, choose func(*DIDDocument, string) (*VerificationMethodEntry, error)) (*VerificationMethodEntry, string, error) {
	if resolver == nil {
		return nil, "", fmt.Errorf("document resolver is not configured")
	}

	url := NormalizeVerificationMethodURL(did, pinnedKid)
	vmDID := did
	if pinnedKid != "" {
		owner, err := vmurl.Document(url)
		if err != nil {
			return nil, "", pinError(fmt.Errorf("%w: %w", err, ErrMethodNotFound), did, pinnedKid, url)
		}
		// A URL with no fragment names no document: the signer's own must hold it.
		if owner != "" {
			vmDID = owner
		}
	}

	doc, err := resolver.ResolveDocument(ctx, vmDID)
	if err != nil {
		return nil, "", fmt.Errorf("failed to resolve DID %q: %w", errtext.Clip(vmDID), err)
	}
	if err := RequireDocumentOf(doc, vmDID); err != nil {
		return nil, "", err
	}
	r, err := doc.read() // once for all the questions below
	if err != nil {
		return nil, "", err
	}
	doc = r.DIDDocument

	var vm *VerificationMethodEntry
	if pinnedKid == "" {
		vm, err = choose(doc, purpose)
	} else {
		if vm, err = doc.methodForPin(purpose, pinnedKid, url); err != nil {
			err = pinError(err, did, pinnedKid, url)
		}
	}
	if err != nil {
		return nil, "", err
	}

	// CID 1.0 §3.3, as every verify route checks it: the key must belong to the
	// document that defines it, or the proof fails at the verifier. That document is
	// not compared with did, since a proof set may hold the proof of another party.
	if err := RequireController(doc, vm); err != nil {
		return nil, "", err
	}
	if err := doc.signableAt(vm, r.index.of(r.base.ID(vm.ID)), time.Now()); err != nil {
		return nil, "", err
	}
	if err := EnsureVMAuthorizedForPurpose(doc, vm.ID, purpose); err != nil {
		return nil, "", err
	}

	return vm, vm.ID, nil
}

// A fragment defined in verificationMethod takes precedence over a bare URN.
// An embedded method or reference blocks the fallback only for its own purpose.
func (d *DIDDocument) methodForPin(purpose, pin, normalized string) (*VerificationMethodEntry, error) {
	k, base, err := d.key(normalized)
	if err != nil {
		return nil, err
	}
	vm, err := d.methodFor(base, purpose, normalized, k)
	if !errors.Is(err, ErrMethodNotFound) || !strings.Contains(pin, ":") {
		return vm, err
	}
	// Only a bare fragment of this document can also name a local, absolute ID.
	if normalized != d.ID+"#"+pin {
		return nil, err
	}
	if p := slices.Index(purposes[:], purpose); p >= 0 && k.in[p].listed {
		return nil, err
	}
	if _, parseErr := vmurl.Document(pin); parseErr != nil {
		return nil, err
	}
	return d.MethodFor(purpose, pin)
}

// pinError adds to err, for a pin that url was made from, what to pin when it was
// meant as a fragment: one that holds "://" is read as a full URL.
func pinError(err error, did, pinnedKid, url string) error {
	if url != pinnedKid || !strings.Contains(url, "://") || strings.Contains(url, "#") {
		return err
	}
	return fmt.Errorf("%w; %q is read as a full URL, so if it is a fragment pin %q", err, errtext.Clip(url), errtext.Clip(did+"#"+url))
}

// NormalizeVerificationMethodURL turns a caller-supplied kid into a full
// "did#fragment" URL. Accepts three input forms:
//   - "did:example:123#key-1", "https://example.com/1#key-1",
//     "https://example.com/keys/1" → returned as-is (already full URL)
//   - "#key-1"                  → "<did>#key-1"
//   - "key-1"                   → "<did>#key-1"
//
// A fragment holds no "#" (RFC 3986 §3.5), so a kid with one after its start is a
// full URL; so is one that starts with "did:" or holds "://". A fragment that holds
// "://" itself has to be passed with its "#" or in the full id: without, it can name another
// method of the same document. Other URLs, such as a URN without a fragment, normalize
// to fragments for compatibility. SelectVMForPurpose and the signing helpers
// also try the URL itself if the fragment has no definition or reference for
// the requested purpose. Use a leading "#" to request only the fragment.
func NormalizeVerificationMethodURL(did, kid string) string {
	if kid == "" {
		return ""
	}
	if strings.HasPrefix(kid, "#") {
		return did + kid
	}
	if strings.HasPrefix(kid, "did:") || strings.Contains(kid, "://") || strings.Contains(kid, "#") {
		return kid
	}
	return did + "#" + kid
}
