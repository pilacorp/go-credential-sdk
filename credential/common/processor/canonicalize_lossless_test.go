package processor

import (
	"bytes"
	"strings"
	"testing"
)

// CanonicalizeDocumentLossless is what legacy hex and JsonWebSignature2020
// proofs are signed and verified over. VC Data Integrity § "Securing Data
// Losslessly" requires an error, not a silent drop, when a term is undefined:
// a dropped field is not covered by the signature.
func TestCanonicalizeDocumentLossless_RejectsUndefinedTerm(t *testing.T) {
	_, err := CanonicalizeDocumentLossless(docWithUndefinedTerm())
	if err == nil {
		t.Fatal("expected an error for a term missing from @context, got nil")
	}
	if !strings.Contains(err.Error(), "invalid property") {
		t.Errorf("expected an invalid-property error, got: %v", err)
	}
}

// For a document whose every term is defined the bytes must not change, or
// every legacy proof already issued would stop verifying.
func TestCanonicalizeDocumentLossless_SameBytesWhenNothingDropped(t *testing.T) {
	doc := func() map[string]interface{} {
		return map[string]interface{}{
			"@context": []interface{}{
				"https://www.w3.org/ns/credentials/v2",
				"https://www.w3.org/ns/credentials/examples/v2",
			},
			"type":   []interface{}{"VerifiableCredential"},
			"issuer": "did:example:issuer",
			"credentialSubject": map[string]interface{}{
				"id":   "did:example:subject",
				"cccd": "001200000001",
			},
		}
	}

	lax, err := CanonicalizeDocument(doc())
	if err != nil {
		t.Fatal(err)
	}
	lossless, err := CanonicalizeDocumentLossless(doc())
	if err != nil {
		t.Fatalf("expected a fully defined document to canonicalize, got: %v", err)
	}
	if !bytes.Equal(lax, lossless) {
		t.Fatalf("canonical bytes differ:\nlax:\n%s\nlossless:\n%s", lax, lossless)
	}
	if !strings.Contains(string(lossless), "001200000001") {
		t.Fatalf("expected cccd in the canonical output, got:\n%s", lossless)
	}
}
