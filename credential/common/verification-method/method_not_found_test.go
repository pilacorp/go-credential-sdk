package verificationmethod

import (
	"errors"
	"testing"
	"time"
)

// A key the document does not list, or does not list for the purpose, is
// ErrMethodNotFound however the key was asked for.
func TestErrMethodNotFound_KeyNotListed(t *testing.T) {
	const did = "did:example:a"
	doc := &DIDDocument{
		ID:                 did,
		VerificationMethod: []VerificationMethodEntry{{ID: did + "#key-1", Controller: did}},
		Authentication:     []string{did + "#key-1"},
	}
	_, unknown := FindVerificationMethod(doc, did+"#key-2")
	_, noneForPurpose := SelectLatestActiveVMForPurpose(doc, "assertionMethod")
	_, noneOfKind := SelectLatestActiveVMForKey(doc, "authentication", KeyP256)
	_, pinned := SelectVMForPurpose(doc, "authentication", "key-2")
	for name, err := range map[string]error{
		"a kid not in the document":        pinned,
		"a key not in the document":        unknown,
		"no key for the purpose":           noneForPurpose,
		"no key of the kind asked for":     noneOfKind,
		"a key listed for another purpose": EnsureVMAuthorizedForPurpose(doc, did+"#key-1", "assertionMethod"),
	} {
		if !errors.Is(err, ErrMethodNotFound) {
			t.Errorf("%s: err = %v, want ErrMethodNotFound", name, err)
		}
	}
	if err := EnsureVMAuthorizedForPurpose(doc, did+"#key-1", "capabilityInvocation"); err == nil || errors.Is(err, ErrMethodNotFound) {
		t.Errorf("a purpose the SDK does not check: err = %v, want another error", err)
	}

	// A listed key that may not sign was found; the error says why it is refused.
	revoked := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	doc.VerificationMethod[0].Revoked = &revoked
	if _, err := SelectLatestActiveVMForPurpose(doc, "authentication"); !errors.Is(err, ErrKeyRevoked) || errors.Is(err, ErrMethodNotFound) {
		t.Errorf("only a revoked key: err = %v, want ErrKeyRevoked alone", err)
	}
}
