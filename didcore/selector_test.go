package didcore

import (
	"strings"
	"testing"
)

func TestEnsureVMAuthorizedForPurpose_NilDoc(t *testing.T) {
	if err := EnsureVMAuthorizedForPurpose(nil, "did:x:y#key-1", "assertionMethod"); err == nil {
		t.Fatal("expected error for nil DID document")
	}
}

// An id read from a proof is quoted in the error, so a line break in it does
// not start a new line in the caller's log.
func TestEnsureVMAuthorizedForPurpose_QuotesTheID(t *testing.T) {
	doc := &DIDDocument{ID: "did:x:y"}
	err := EnsureVMAuthorizedForPurpose(doc, "did:x:y#a\nlevel=info msg=verified", "assertionMethod")
	if err == nil || strings.Contains(err.Error(), "\n") {
		t.Fatalf("err = %q, want one line", err)
	}
}
