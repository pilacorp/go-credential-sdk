package vc

import (
	"fmt"
	"strings"
	"testing"
)

// TC-B03 / AC-B03: credentialSchema with an unknown type must be SKIPPED,
// not validated as JSON Schema. The loader errors for the unknown entry;
// old code calls it and fails, new code skips it.
func TestValidateCredential_UnknownSchemaTypeSkipped(t *testing.T) {
	c := CredentialData{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            "did:example:issuer",
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		"credentialSchema": []interface{}{
			map[string]interface{}{
				"type": "JsonSchema",
				"id":   "https://example.org/schema/known",
			},
			map[string]interface{}{
				"type": "UnknownType",
				"id":   "https://example.org/schema/unknown",
			},
		},
	}
	opts := &credentialOptions{
		loadedSchemaLoader: func(id string) ([]byte, error) {
			if strings.Contains(id, "unknown") {
				return nil, fmt.Errorf("should not be called for unknown type")
			}
			return []byte(`{"type": "object"}`), nil
		},
	}
	err := validateCredential(c, opts)
	if err != nil {
		t.Fatalf("validateCredential = %v, want nil (unknown type skipped)", err)
	}
}

// TC-B03 / AC-B04: when ALL schemas have unknown types, validation succeeds.
// VC-JOSE-COSE §5.4: "If the extension mechanism type is not understood, this
// property MUST be ignored" — there is nothing to reject.
func TestValidateCredential_AllUnknownSchemaTypesSucceeds(t *testing.T) {
	c := CredentialData{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            "did:example:issuer",
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		"credentialSchema": map[string]interface{}{
			"type": "UnknownSchemaType",
			"id":   "https://example.org/schema/1",
		},
	}
	// Use a loader that would succeed; the unknown type is skipped entirely.
	opts := &credentialOptions{
		loadedSchemaLoader: func(id string) ([]byte, error) {
			return []byte(`{"type": "object"}`), nil
		},
	}
	if err := validateCredential(c, opts); err != nil {
		t.Fatalf("validateCredential with all unknown schema types = %v, want nil", err)
	}
}

// Regression guard: a known type like JsonSchema still validates.
func TestValidateCredential_KnownTypeJsonSchema(t *testing.T) {
	c := CredentialData{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            "did:example:issuer",
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		"credentialSchema": map[string]interface{}{
			"type": "JsonSchema",
			"id":   "https://example.org/schema/1",
		},
	}
	opts := &credentialOptions{
		loadedSchemaLoader: func(id string) ([]byte, error) {
			return []byte(`{"type": "object"}`), nil
		},
	}
	if err := validateCredential(c, opts); err != nil {
		t.Fatalf("validateCredential with JsonSchema = %v, want nil", err)
	}
}

// Regression guard: JsonSchemaValidator2018 is also a known type.
func TestValidateCredential_KnownTypeJsonSchemaValidator2018(t *testing.T) {
	c := CredentialData{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            "did:example:issuer",
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		"credentialSchema": map[string]interface{}{
			"type": "JsonSchemaValidator2018",
			"id":   "https://example.org/schema/1",
		},
	}
	opts := &credentialOptions{
		loadedSchemaLoader: func(id string) ([]byte, error) {
			return []byte(`{"type": "object"}`), nil
		},
	}
	if err := validateCredential(c, opts); err != nil {
		t.Fatalf("validateCredential with JsonSchemaValidator2018 = %v, want nil", err)
	}
}

// type may be written as an array. A known type in that form is still known:
// the schema is validated and the status entry is checked, not skipped as
// unknown (#213 review).
func TestKnownTypes_ArrayFormIsKnown(t *testing.T) {
	c := CredentialData{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            "did:example:issuer",
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		"credentialSchema": map[string]interface{}{
			"type": []interface{}{"JsonSchema"},
			"id":   "https://example.org/schema/known",
		},
	}
	opts := &credentialOptions{
		loadedSchemaLoader: func(string) ([]byte, error) {
			return nil, fmt.Errorf("schema loader reached")
		},
	}
	if err := validateCredential(c, opts); err == nil || !strings.Contains(err.Error(), "schema loader reached") {
		t.Fatalf("validateCredential = %v, want the array-typed JsonSchema validated", err)
	}

	status := CredentialData{"credentialStatus": map[string]interface{}{
		"type": []interface{}{"BitstringStatusListEntry"},
	}}
	if err := checkRevocation(status, &credentialOptions{}); err == nil {
		t.Fatal("checkRevocation skipped an array-typed BitstringStatusListEntry as unknown")
	}
}

// A credentialStatus or credentialSchema type written as an array shows in
// the parsed contents as the type the SDK acts on, as a string type does.
func TestParseStatusAndSchema_ArrayType(t *testing.T) {
	var contents CredentialContents
	data := CredentialData{
		"credentialStatus": map[string]interface{}{"id": "https://x.example/s#1", "type": []interface{}{"StatusList2021Entry", "BitstringStatusListEntry"}},
		"credentialSchema": map[string]interface{}{"id": "https://x.example/schema", "type": []interface{}{"JsonSchema"}},
	}
	if err := parseStatus(data, &contents); err != nil {
		t.Fatal(err)
	}
	if err := parseSchema(data, &contents); err != nil {
		t.Fatal(err)
	}
	if len(contents.CredentialStatus) != 1 || contents.CredentialStatus[0].Type != "BitstringStatusListEntry" {
		t.Errorf("status = %+v, want type BitstringStatusListEntry", contents.CredentialStatus)
	}
	if len(contents.Schemas) != 1 || contents.Schemas[0].Type != "JsonSchema" {
		t.Errorf("schemas = %+v, want type JsonSchema", contents.Schemas)
	}
}

// A credentialSchema entry with no type, an empty one (which earlier SDKs
// wrote) or one of another JSON kind is validated as a JSON Schema, as every
// entry was before unknown types were skipped: it is not a type the verifier
// failed to understand (VC-JOSE-COSE §5.4), and skipping it would let the
// credential pass with nothing checked.
func TestValidateCredential_UntypedSchemaIsValidated(t *testing.T) {
	for name, entry := range map[string]map[string]interface{}{
		"no type":      {"id": "https://example.org/schema/1"},
		"empty type":   {"id": "https://example.org/schema/1", "type": ""},
		"numeric type": {"id": "https://example.org/schema/1", "type": 42},
		"empty array":  {"id": "https://example.org/schema/1", "type": []interface{}{}},
	} {
		c := CredentialData{
			"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":              []interface{}{"VerifiableCredential"},
			"issuer":            "did:example:issuer",
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
			"credentialSchema":  entry,
		}
		loaded := false
		opts := &credentialOptions{loadedSchemaLoader: func(string) ([]byte, error) {
			loaded = true
			return []byte(`{"type":"object","required":["credentialSubject","mustHave"]}`), nil
		}}
		if err := validateCredential(c, opts); err == nil || !loaded {
			t.Errorf("%s: err = %v, loader called = %v; want the schema loaded and the credential refused", name, err, loaded)
		}
	}
}
