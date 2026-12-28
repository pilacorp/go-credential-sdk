package vc_test

import (
	"encoding/json"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// schemaOfAType is a JSON Schema that describes a property named type, as the
// jsonSchema of a JsonSchemaCredential does when it describes credentials.
func schemaOfAType() map[string]interface{} {
	return map[string]interface{}{"type": "JsonSchema", "jsonSchema": map[string]interface{}{
		"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object",
		"properties": map[string]interface{}{"type": map[string]interface{}{"type": "array", "contains": map[string]interface{}{"const": "ExampleDegree"}}},
	}}
}

// The member the compacted-form check walks differs by format: the whole
// document under a Data Integrity proof, and what the SDK reads by name in a
// token.
func TestVerify_ASchemaWithAPropertyNamedType(t *testing.T) {
	did, priv, resolver := joseSetup(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	subject := schemaOfAType()
	subject["id"] = "https://example.org/schemas/degree.json"
	status := map[string]interface{}{"id": "https://example.org/status/1#7", "type": "BitstringStatusListEntry", "statusPurpose": "revocation",
		"statusListIndex": "7", "statusListCredential": "https://example.org/status/1", "described": schemaOfAType()}
	doc := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"},
		"id":       "https://example.org/credentials/degree-schema", "type": []interface{}{"VerifiableCredential", "JsonSchemaCredential"},
		"issuer": did, "validFrom": "2024-01-01T00:00:00Z", "credentialSubject": subject, "credentialStatus": status,
	}
	verify := func(t *testing.T, signed []byte) {
		t.Helper()
		cred, err := vc.ParseCredential(signed)
		if err != nil {
			t.Fatal(err)
		}
		if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
			t.Errorf("Verify = %v", err)
		}
	}

	t.Run("Data Integrity", func(t *testing.T) {
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		cred, err := vc.ParseCredential(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := cred.(*vc.JSONCredential).AddProofByProvider(prov, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver)); err != nil {
			t.Fatal(err)
		}
		signed, err := cred.GetContents()
		if err != nil {
			t.Fatal(err)
		}
		verify(t, signed)
	})
	t.Run("vc+jwt", func(t *testing.T) {
		verify(t, []byte(signJOSEByHand(t, prov, "vc+jwt", did+"#key-1", doc)))
	})
	t.Run("vc+sd-jwt", func(t *testing.T) {
		verify(t, []byte(signJOSEByHand(t, prov, "vc+sd-jwt", did+"#key-1", doc)+"~"))
	})
	t.Run("vc+cose", func(t *testing.T) {
		verify(t, signedCOSEPayload(t, did, priv, doc))
	})
}
