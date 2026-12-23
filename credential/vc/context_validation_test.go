package vc

import (
	"errors"
	"strings"
	"testing"
)

// A Data Integrity proof is over the RDF, so a holder who rewrites a context
// the issuer defined changes what the names mean with the proof still valid:
// here level and grade swap meanings and values. VC Data Integrity 1.0 §4.6
// refuses any @context the verifier has not approved.
func TestVerify_ContextValidation(t *testing.T) {
	raw, opts := signCredentialJSON(t, `{
		"@context": ["https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2",
			{"award": "https://uni.example/award"}],
		"id": "urn:uuid:context-validation", "type": ["VerifiableCredential"], "issuer": "did:example:issuer-179v",
		"validFrom": "2025-01-01T00:00:00Z",
		"credentialSubject": {"id": "did:example:holder", "award": {"level": "A", "grade": "F"}}
	}`)
	resolverOnly, approved := opts[:1], opts
	if err := verifyJSON(t, raw, approved); err != nil {
		t.Fatalf("as signed, context approved: %v", err)
	}
	if err := verifyJSON(t, raw, resolverOnly); !errors.Is(err, ErrUnknownContext) || !strings.Contains(err.Error(), "vc.WithKnownContexts") {
		t.Fatalf("as signed, context not approved: err = %v, want ErrUnknownContext naming vc.WithKnownContexts", err)
	}

	swapped := editJSON(t, raw, func(doc map[string]interface{}) {
		doc["@context"] = append(doc["@context"].([]interface{}), map[string]interface{}{
			"level": "https://www.w3.org/ns/credentials/examples#grade",
			"grade": "https://www.w3.org/ns/credentials/examples#level"})
		a := doc["credentialSubject"].(map[string]interface{})["award"].(map[string]interface{})
		a["level"], a["grade"] = a["grade"], a["level"]
	})
	aliased := editJSON(t, raw, func(doc map[string]interface{}) {
		doc["@context"] = append(doc["@context"].([]interface{}), map[string]interface{}{
			"lvl": "https://www.w3.org/ns/credentials/examples#level"})
		a := doc["credentialSubject"].(map[string]interface{})["award"].(map[string]interface{})
		a["lvl"] = a["level"]
		delete(a, "level")
	})
	for name, edited := range map[string][]byte{"level and grade swapped": swapped, "level renamed": aliased} {
		t.Run(name, func(t *testing.T) {
			if err := verifyJSON(t, edited, approved); !errors.Is(err, ErrUnknownContext) {
				t.Fatalf("err = %v, want ErrUnknownContext", err)
			}
		})
	}
}

// A credential that names only contexts the SDK bundles needs no option.
func TestVerify_BundledContextsNeedNoApproval(t *testing.T) {
	raw, opts := signCredentialJSON(t, `{
		"@context": ["https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"],
		"id": "urn:uuid:bundled", "type": ["VerifiableCredential"], "issuer": "did:example:issuer-179v",
		"validFrom": "2025-01-01T00:00:00Z",
		"credentialSubject": {"id": "did:example:holder", "award": {"level": "A"}}
	}`)
	if err := verifyJSON(t, raw, opts[:1]); err != nil {
		t.Fatalf("err = %v", err)
	}
}

// The legacy hex proof of SDK v1.10.0 and earlier is over the RDF too.
func TestVerify_ContextValidationOnLegacyHexProof(t *testing.T) {
	raw, opts := signLegacyHexJSON(t, `{
		"@context": ["https://www.w3.org/2018/credentials/v1", {"@vocab": "https://example.org/vocab#"}],
		"id": "urn:uuid:legacy-ctx", "type": ["VerifiableCredential"], "issuer": "did:example:legacy-v1",
		"issuanceDate": "2020-01-01T00:00:00Z",
		"credentialSubject": {"id": "did:example:holder", "degree": "BSc"}
	}`)
	if err := verifyJSON(t, raw, opts); err != nil {
		t.Fatalf("context approved: %v", err)
	}
	for name, o := range map[string][]CredentialOpt{
		"default":                  opts[:1],
		"with WithLegacyDocuments": append(append([]CredentialOpt{}, opts[:1]...), WithLegacyDocuments()),
	} {
		t.Run(name, func(t *testing.T) {
			if err := verifyJSON(t, raw, o); !errors.Is(err, ErrUnknownContext) {
				t.Fatalf("err = %v, want ErrUnknownContext", err)
			}
		})
	}
}
