package verificationmethod

import (
	"context"
	"errors"
	"testing"
)

// A deactivated DID has no key to sign or verify with (DID Resolution §4.3),
// whichever resolver hands over its document.
func TestRequireDocumentOf_Deactivated(t *testing.T) {
	const did = "did:example:gone"
	vm := NewSecp256k1VM(did, "key-1", "04")
	for _, tc := range []struct {
		name     string
		metadata map[string]interface{}
		want     error
	}{
		{"no metadata", nil, nil},
		{"active", map[string]interface{}{"deactivated": false}, nil},
		{"deactivated", map[string]interface{}{"deactivated": true}, ErrDIDNotFound},
		{"not a boolean", map[string]interface{}{"deactivated": "true"}, ErrInvalidDocument},
		{"null", map[string]interface{}{"deactivated": nil}, ErrInvalidDocument},
	} {
		doc := NewDIDDocument(did, vm)
		doc.DIDDocumentMetadata = tc.metadata
		if err := RequireDocumentOf(doc, did); !errors.Is(err, tc.want) {
			t.Errorf("%s: RequireDocumentOf = %v, want %v", tc.name, err, tc.want)
		}
		if _, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "key-1", NewStaticResolver(doc)); !errors.Is(err, tc.want) {
			t.Errorf("%s: ResolveSigningVM = %v, want %v", tc.name, err, tc.want)
		}
		if _, err := ResolveVerificationMethodURLForKey(context.Background(), did, "assertionMethod", KeySecp256k1, NewStaticResolver(doc)); !errors.Is(err, tc.want) {
			t.Errorf("%s: ResolveVerificationMethodURLForKey = %v, want %v", tc.name, err, tc.want)
		}
		// A caller that signs outside the SDK picks its key from the document.
		if _, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod"); !errors.Is(err, tc.want) {
			t.Errorf("%s: SelectLatestActiveVMForPurpose = %v, want %v", tc.name, err, tc.want)
		}
		if _, err := SelectDefaultSigningVM(doc, "assertionMethod"); !errors.Is(err, tc.want) {
			t.Errorf("%s: SelectDefaultSigningVM = %v, want %v", tc.name, err, tc.want)
		}
		// A verifier that names the key asks RequireDocumentOf itself.
		if _, err := SelectVMForPurpose(doc, "assertionMethod", "key-1"); err != nil {
			t.Errorf("%s: SelectVMForPurpose with a kid = %v", tc.name, err)
		}
		// A deactivated DID often has no key left.
		if tc.want == nil {
			continue
		}
		if _, err := SelectLatestActiveVMForPurpose(nil, "assertionMethod"); err == nil {
			t.Error("SelectLatestActiveVMForPurpose accepts no document")
		}
		emptied := &DIDDocument{ID: did, DIDDocumentMetadata: tc.metadata}
		if _, err := SelectLatestActiveVMForPurpose(emptied, "assertionMethod"); !errors.Is(err, tc.want) {
			t.Errorf("%s, no keys: SelectLatestActiveVMForPurpose = %v, want %v", tc.name, err, tc.want)
		}
	}
}
