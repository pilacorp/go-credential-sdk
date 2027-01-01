package vp_test

import (
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// A JSON Schema that describes a property named type, in a member of the
// presentation and in a credential it carries, as is and enveloped.
func TestJSONPresentation_ASchemaWithAPropertyNamedType(t *testing.T) {
	resolver, prov := joseVPFixture(t, envelopeDID)
	schema := map[string]interface{}{"type": "JsonSchema", "jsonSchema": map[string]interface{}{
		"type": "object", "properties": map[string]interface{}{"type": map[string]interface{}{"type": "string"}}}}
	const undefinedTerms = "https://www.w3.org/ns/credentials/undefined-terms/v2"

	contents := joseVPCredentialContents(envelopeDID)
	contents.Context = []interface{}{"https://www.w3.org/ns/credentials/v2", undefinedTerms}
	contents.Subject = []vc.Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{"described": schema}}}
	carried, err := vc.NewJSONCredential(contents)
	if err != nil {
		t.Fatal(err)
	}
	if err := carried.AddProofByProvider(prov, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver)); err != nil {
		t.Fatal(err)
	}
	enveloped, err := vc.NewJOSECredential(contents, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	if err := enveloped.AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
		t.Fatal(err)
	}

	presentation := envelopedVPContents(carried, enveloped)
	presentation.Context = append(presentation.Context, undefinedTerms)
	presentation.CustomFields = map[string]interface{}{"described": schema}
	doc := signedJSONVP(t, resolver, prov, presentation)
	if _, err := vp.ParsePresentation(mustMarshal(t, doc), vp.WithResolver(resolver), vp.WithVerifyProof(),
		vp.WithVCValidation(vc.WithResolver(resolver))); err != nil {
		t.Fatalf("parse and verify: %v", err)
	}
}
