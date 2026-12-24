package processor

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestCanonicalizeDocumentLossless_RejectsUndefinedTerm(t *testing.T) {
	_, err := CanonicalizeDocumentLossless(docWithUndefinedTerm())
	if err == nil {
		t.Fatal("expected an error for a term missing from @context, got nil")
	}
	if !strings.Contains(err.Error(), "invalid property") {
		t.Errorf("expected an invalid-property error, got: %v", err)
	}
}

// A blank node property has no RDF form, unless it is a key inside a JSON
// literal, which is signed as data.
func TestCanonicalizeDocumentLossless_BlankNodeProperty(t *testing.T) {
	doc := func(subject map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2", map[string]interface{}{"data": map[string]interface{}{"@id": "urn:x:data", "@type": "@json"}}},
			"type":              []interface{}{"VerifiableCredential"},
			"credentialSubject": subject,
		}
	}
	added := doc(map[string]interface{}{"id": "did:example:s", "_:vip": "gold"})
	if _, err := CanonicalizeDocumentLossless(added); err == nil || !strings.Contains(err.Error(), `"_:vip"`) {
		t.Errorf("CanonicalizeDocumentLossless: err = %v, want a refusal that names _:vip", err)
	}
	if _, err := Canonicalize(added); err == nil || !strings.Contains(err.Error(), `"_:vip"`) {
		t.Errorf("Canonicalize: err = %v, want a refusal that names _:vip", err)
	}
	if _, err := CanonicalizeDocument(added); err != nil {
		t.Errorf("CanonicalizeDocument must keep the digests already anchored: %v", err)
	}
	if _, _, err := CompactedForms(added); !errors.Is(err, ErrNotCompactedForm) || !strings.Contains(err.Error(), `"_:vip"`) {
		t.Errorf("CompactedForms: err = %v, want ErrNotCompactedForm that names _:vip", err)
	}
	for key, value := range map[string]string{"_:vip": "gold", "@type": "Person", "@id": "#me"} {
		literal := doc(map[string]interface{}{"id": "did:example:s", "data": map[string]interface{}{key: value}})
		for name, canonicalize := range map[string]func(map[string]interface{}, ...JSONLDOptions) ([]byte, error){
			"Canonicalize": Canonicalize, "CanonicalizeDocumentLossless": CanonicalizeDocumentLossless,
		} {
			out, err := canonicalize(literal)
			if err != nil || !strings.Contains(string(out), key) || !strings.Contains(string(out), value) {
				t.Errorf("%s: a key of a JSON literal is signed data: err = %v, out = %s", name, err, out)
			}
		}
	}
}

// Same bytes as before, or issued legacy proofs stop verifying.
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
