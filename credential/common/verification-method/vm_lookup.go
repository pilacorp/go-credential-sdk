package verificationmethod

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/tokenkey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vmurl"
)

// DIDFromVerificationMethodURL returns the DID of a verification method URL,
// "did:nda:0xabc" of "did:nda:0xabc#key-1": the part before the first "#". A
// URL that does not start with "did:", or has no "#", names no key of a DID
// document; the error wraps ErrMethodNotFound.
func DIDFromVerificationMethodURL(verificationMethodURL string) (string, error) {
	if !strings.HasPrefix(verificationMethodURL, "did:") {
		return "", fmt.Errorf("%q is not a DID URL; it must name a key in the signer's DID document: %w", errtext.Clip(verificationMethodURL), ErrMethodNotFound)
	}
	did, _, found := strings.Cut(verificationMethodURL, "#")
	if !found {
		return "", fmt.Errorf("%q has no \"#\", so it names no key of the DID document: %w", errtext.Clip(verificationMethodURL), ErrMethodNotFound)
	}
	return did, nil
}

// FindVerificationMethod returns the VerificationMethodEntry that
// verificationMethodURL names; the entry returned carries the absolute id.
// The URL and the listed ids are read absolute against the document id
// ("#k1" as did#k1, "k1" as a path, for a DID did/k1). An entry written as that absolute id is matched before
// one that only becomes it, so when a document lists one id both ways the
// entry written in full is the one returned, whichever spelling the caller
// passes. Two different methods whose ids come to that URL, one of them by a path,
// are refused. Callers that hold a bare fragment should normalize it first.
// Only the methods verificationMethod lists are searched; a method a
// relationship embeds is found with MethodFor. The method may be revoked and its
// DID deactivated: apply RequireDocumentOf to the document first.
func FindVerificationMethod(doc *DIDDocument, verificationMethodURL string) (*VerificationMethodEntry, error) {
	if doc == nil {
		return nil, fmt.Errorf("did document is nil")
	}
	if verificationMethodURL == "" {
		return nil, fmt.Errorf("verification method is empty")
	}

	base := vmurl.At(doc.ID)
	want := base.Resolve(verificationMethodURL)
	found := -1
	var hasSegment, conflict bool
	for i := range doc.VerificationMethod {
		id := doc.VerificationMethod[i].ID
		if !base.Is(id, want) {
			continue
		}
		// The segment may appear after two conflicting absolute entries.
		// Keep that conflict even if the preferred spelling changes.
		hasSegment = hasSegment || vmurl.IsSegment(id)
		if found >= 0 && !conflict {
			same := doc.VerificationMethod[i]
			same.ID = doc.VerificationMethod[found].ID
			conflict = !reflect.DeepEqual(same, doc.VerificationMethod[found])
		}
		if hasSegment && conflict {
			return nil, errTwoMethods(want)
		}
		if found < 0 || id == want && doc.VerificationMethod[found].ID != want {
			found = i
		}
	}
	if found >= 0 {
		return doc.listedMethod(base, found), nil
	}
	return nil, fmt.Errorf("verification method %q not found in DID %q document: %w", errtext.Clip(verificationMethodURL), errtext.Clip(doc.ID), ErrMethodNotFound)
}

// errTwoMethods is not ErrMethodNotFound: a caller that goes on without the method
// must not go on without its revoked or expires.
func errTwoMethods(id string) error {
	return fmt.Errorf("two different verification methods have the id %q: %w", errtext.Clip(id), ErrInvalidDocument)
}

// RequireDocumentOf checks that doc, which a ResolverProvider returned for
// did, is the document of did and that did is active, so every provider is held
// to what HTTPResolver refuses itself. The document of another DID gives no key
// of did, and neither does a DIDDocumentMetadata whose deactivated is not a
// boolean: both wrap ErrInvalidDocument. deactivated true (DID Resolution §4.3)
// wraps ErrDIDNotFound.
func RequireDocumentOf(doc *DIDDocument, did string) error {
	if doc == nil {
		return fmt.Errorf("%w: the resolver returned no document for %q", ErrInvalidDocument, errtext.Clip(did))
	}
	if doc.ID != did {
		return fmt.Errorf("%w: document id %q is not the DID %q resolved", ErrInvalidDocument, errtext.Clip(doc.ID), errtext.Clip(did))
	}
	return requireActive(doc)
}

// requireActive refuses the document of a deactivated DID, as RequireDocumentOf
// says. The selectors ask it too, for a caller that hands them a document.
func requireActive(doc *DIDDocument) error {
	if v, stated := doc.DIDDocumentMetadata["deactivated"]; stated {
		deactivated, ok := v.(bool)
		if !ok {
			return fmt.Errorf("%w: didDocumentMetadata.deactivated of %q is not a boolean", ErrInvalidDocument, errtext.Clip(doc.ID))
		}
		if deactivated {
			return fmt.Errorf("DID %q is deactivated: %w", errtext.Clip(doc.ID), ErrDIDNotFound)
		}
	}
	return nil
}

// RequireController checks that vm belongs to doc. CID 1.0 §3.3 takes the
// document from the verification method URL and requires both the document id and
// the method's controller to equal it, whatever the scheme of the URL, which has to
// be valid: "https://" is refused. Of a DID URL with a fragment only the DID is
// checked. A method
// id written relative ("#k1") is read against the document id, as the lookups
// read it. An id with no fragment, which VC-JOSE-COSE §4.2 shows for a kid, names
// no document: its controller must be doc, and it is not doc.ID, which names the
// document itself. Such an id may be any URL, also one under another party's name:
// it proves only that doc lists the key, never that this party does. A caller that
// needs a DID URL asks DIDFromVerificationMethodURL. Every refusal of a method wraps
// ErrMethodNotFound.
func RequireController(doc *DIDDocument, vm *VerificationMethodEntry) error {
	if doc == nil || vm == nil {
		return fmt.Errorf("verification method controller cannot be checked without a document and a method")
	}
	id := vmurl.At(doc.ID).Resolve(vm.ID)
	owner, err := vmurl.Document(id)
	if err != nil {
		return fmt.Errorf("%w: %w", err, ErrMethodNotFound)
	}
	if id == doc.ID {
		return fmt.Errorf("verification method %q has the id of its document, so it names no key: %w", errtext.Clip(id), ErrMethodNotFound)
	}
	if owner == "" {
		owner = doc.ID
	}
	if doc.ID != owner {
		return fmt.Errorf("DID document id %q is not the DID %q that verification method %q belongs to: %w", errtext.Clip(doc.ID), errtext.Clip(owner), errtext.Clip(id), ErrMethodNotFound)
	}
	if vm.Controller != owner {
		return fmt.Errorf("verification method %q controller %q is not the DID %q it belongs to: %w", errtext.Clip(id), errtext.Clip(vm.Controller), errtext.Clip(owner), ErrMethodNotFound)
	}
	return nil
}

// requireTokenKey checks that vm may sign a JOSE or COSE token of signer
// (tokenkey.Check). vm.ID is absolute, as the lookups return it.
func requireTokenKey(signer string, vm *VerificationMethodEntry) error {
	if err := tokenkey.Check(signer, tokenKeyMethod(vm)); err != nil {
		return fmt.Errorf("%w: %w", err, ErrMethodNotFound)
	}
	return nil
}
