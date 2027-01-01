package didcore

import (
	"crypto"
	"errors"
	"fmt"
)

// Faults are the sentinels a caller wants wrapped around the errors of reading
// a resolution result or a DID document. This module states no sentinel of
// another module's contract, so the caller that owes such a contract supplies
// its own: digitalcredential/issuerkey/didresolver passes issuerkey.ErrIssuerNotSupported
// and issuerkey.ErrNoUsableKey, and gets exactly the errors it returned before
// this code moved here.
//
// A zero Faults falls back to ErrDocumentUnusable for both, for a caller that
// owes no such contract.
type Faults struct {
	// Refused is wrapped when the resolver refuses the DID or its method: the
	// DID is not one it serves, which is not the same as having no usable key.
	Refused error
	// Unusable is wrapped when a resolution result or a document was received
	// but must not be used: no such DID, deactivated, or malformed.
	Unusable error
}

// ErrDocumentUnusable is wrapped by an error of a document that must not be
// used when the caller named no sentinel of its own.
var ErrDocumentUnusable = errors.New("didcore: DID document unusable")

func (f Faults) refused() error {
	if f.Refused != nil {
		return f.Refused
	}
	return ErrDocumentUnusable
}

func (f Faults) unusable() error {
	if f.Unusable != nil {
		return f.Unusable
	}
	return ErrDocumentUnusable
}

// fault is the error of a resolution result or document that must not be used;
// the arguments are text of this package, never the document's.
func (f Faults) fault(format string, a ...any) error {
	return fmt.Errorf("%w: didresolver: "+format, append([]any{f.unusable()}, a...)...)
}

// PublicKey is a key a DID document publishes, with the id of the verification
// method that holds it. It is also the key issuerkey.Resolver returns.
type PublicKey struct {
	KID    string
	Public crypto.PublicKey
}
