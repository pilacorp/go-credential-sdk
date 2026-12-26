package verificationmethod

import (
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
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
// ("#k1" as did#k1). An entry written as that absolute id is matched before
// one that only becomes it, so when a document lists one id both ways the
// entry written in full is the one returned, whichever spelling the caller
// passes. Callers that hold a bare fragment should normalize it first.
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

	want := documentID(doc.ID, verificationMethodURL)
	for i := range doc.VerificationMethod {
		if doc.VerificationMethod[i].ID == want {
			return doc.listedMethod(i), nil
		}
	}
	for i := range doc.VerificationMethod {
		if documentID(doc.ID, doc.VerificationMethod[i].ID) == want {
			return doc.listedMethod(i), nil
		}
	}
	return nil, fmt.Errorf("verification method %q not found in DID %q document: %w", errtext.Clip(verificationMethodURL), errtext.Clip(doc.ID), ErrMethodNotFound)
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
// DID from the verification method URL and requires both the document id and
// the method's controller to equal that DID. A method id written relative
// ("#k1") is read against the document id, as the lookups read it.
func RequireController(doc *DIDDocument, vm *VerificationMethodEntry) error {
	if doc == nil || vm == nil {
		return fmt.Errorf("verification method controller cannot be checked without a document and a method")
	}
	id := documentID(doc.ID, vm.ID)
	did, err := DIDFromVerificationMethodURL(id)
	if err != nil {
		return err
	}
	if doc.ID != did {
		return fmt.Errorf("DID document id %q is not the DID %q that verification method %q belongs to", errtext.Clip(doc.ID), errtext.Clip(did), errtext.Clip(id))
	}
	if vm.Controller != did {
		return fmt.Errorf("verification method %q controller %q is not the DID %q it belongs to", errtext.Clip(id), errtext.Clip(vm.Controller), errtext.Clip(did))
	}
	return nil
}
