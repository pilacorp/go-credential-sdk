package compactform

import (
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// Under the v1 context, which defines the prefix cred, a VCDM 2.0 term comes
// out of the known form as a compact IRI.
func TestCheck_VCDMTermAsCompactIRI(t *testing.T) {
	body := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/2018/credentials/v1", map[string]interface{}{
			"cm": map[string]interface{}{"@id": "https://www.w3.org/2018/credentials#confidenceMethod", "@type": "@id"}}},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            "did:example:issuer",
		"issuanceDate":      "2020-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{"id": "did:example:holder"},
		"cm":                "urn:x:1",
	}
	err := Check(body, Rules{Single: []string{"issuer"}, Nodes: []string{"credentialSubject"}, NamedVCDMTerms: true}, processor.JSONLDLimits{})
	if !errors.Is(err, processor.ErrNotCompactedForm) {
		t.Fatalf("err = %v, want ErrNotCompactedForm", err)
	}
}

// Only a language tag may differ from the own form by case. The holder's
// context gives two spellings one IRI, so the value comes out under the other.
func TestCheck_OnlyTagsIgnoreCase(t *testing.T) {
	for name, c := range map[string]struct{ terms, subject map[string]interface{} }{
		"claim name": {
			map[string]interface{}{
				"Title": map[string]interface{}{"@id": "https://example.org/title", "@language": "en"},
				"title": "https://example.org/title"},
			map[string]interface{}{"Title": map[string]interface{}{"@value": "x", "@language": "fr"}}},
		"claim value": {
			map[string]interface{}{
				"role":  map[string]interface{}{"@id": "https://example.org/role", "@type": "@vocab"},
				"ADMIN": map[string]interface{}{"@id": "https://example.org/admin", "@type": "http://www.w3.org/2001/XMLSchema#date"},
				"admin": "https://example.org/admin"},
			map[string]interface{}{"role": "ADMIN"}},
	} {
		t.Run(name, func(t *testing.T) {
			err := Check(map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2", c.terms},
				"type":              []interface{}{"VerifiableCredential"},
				"issuer":            "did:example:issuer",
				"credentialSubject": c.subject,
			}, Rules{Single: []string{"issuer"}, Nodes: []string{"credentialSubject"}}, processor.JSONLDLimits{})
			if !errors.Is(err, processor.ErrNotCompactedForm) {
				t.Fatalf("err = %v, want ErrNotCompactedForm", err)
			}
		})
	}
}
