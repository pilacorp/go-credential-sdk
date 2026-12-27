package vc

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
)

// TC-B03 / AC-B03: in a form VC-JOSE-COSE §5.4 binds, a credentialSchema with an
// unknown type must be SKIPPED, not validated as JSON Schema. The loader errors
// for the unknown entry;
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
	err := validateCredential(c, opts, afterProof{jose: true})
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
	if err := validateCredential(c, opts, afterProof{jose: true}); err != nil {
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
	if err := validateCredential(c, opts, afterProof{}); err != nil {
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
	if err := validateCredential(c, opts, afterProof{}); err != nil {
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
	if err := validateCredential(c, opts, afterProof{}); err == nil || !strings.Contains(err.Error(), "schema loader reached") {
		t.Fatalf("validateCredential = %v, want the array-typed JsonSchema validated", err)
	}

	status := CredentialData{"credentialStatus": map[string]interface{}{
		"type": []interface{}{"BitstringStatusListEntry"},
	}}
	if err := checkRevocation(status, &credentialOptions{}, afterProof{}); err == nil {
		t.Fatal("checkRevocation skipped an array-typed BitstringStatusListEntry as unknown")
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
		if err := validateCredential(c, opts, afterProof{}); err == nil || !loaded {
			t.Errorf("%s: err = %v, loader called = %v; want the schema loaded and the credential refused", name, err, loaded)
		}
	}
}

// Which entries a check passes over, by the form of the credential: VC-JOSE-COSE
// §5.4 speaks of a type that is there and is not understood, and binds the JOSE and
// COSE forms only.
func TestAfterProof_IgnoresType(t *testing.T) {
	list := func(types ...interface{}) []interface{} { return types }
	for _, tc := range []struct{ known, names []string }{
		{knownSchemaTypes, []string{
			"JsonSchema", "https://www.w3.org/2018/credentials#JsonSchema",
			"JsonSchemaValidator2018", "https://www.w3.org/2018/credentials#JsonSchemaValidator2018",
		}},
		{knownStatusTypes, []string{
			"BitstringStatusListEntry", "https://www.w3.org/ns/credentials/status#BitstringStatusListEntry",
			"StatusList2021Entry", "https://w3id.org/vc/status-list#StatusList2021Entry",
		}},
	} {
		known := tc.known
		for _, name := range tc.names {
			for _, typ := range []interface{}{name, list(name), list("Other", name)} {
				assert.False(t, afterProof{jose: true}.ignoresType(typ, known), "%v", typ)
				assert.False(t, afterProof{}.ignoresType(typ, known), "%v", typ)
			}
		}
		for _, typ := range []interface{}{"Other", list("Other"), list("Other", "Another")} {
			assert.True(t, afterProof{jose: true}.ignoresType(typ, known), "%v", typ)
			assert.False(t, afterProof{}.ignoresType(typ, known), "%v", typ)
		}
		for _, typ := range []interface{}{nil, "", 5, list(), list(""), list("Other", 5)} {
			assert.False(t, afterProof{jose: true}.ignoresType(typ, known), "%v", typ)
		}
	}
}

// Every form validates an entry of a type the SDK knows; one of another type is
// validated too, except in the forms VC-JOSE-COSE §5.4 binds.
func TestVerify_SchemaTypeByForm(t *testing.T) {
	sp, opts := p256TestIssuer(t, entriesIssuer)
	resolver := opts[1]
	loader := WithSchemaLoader(func(string) ([]byte, error) {
		return []byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["absent"]}`), nil
	})
	type credential interface {
		Credential
		AddProofByProvider(signer.SignerProvider, ...CredentialOpt) error
	}
	for form, tc := range map[string]struct {
		build          func(CredentialContents) (credential, error)
		ignoresUnknown bool
	}{
		"JSON-LD":    {build: func(c CredentialContents) (credential, error) { return NewJSONCredential(c) }},
		"VC 1.1 JWT": {build: func(c CredentialContents) (credential, error) { return NewJWTCredential(vc11(c), resolver) }},
		"vc+jwt":     {build: func(c CredentialContents) (credential, error) { return NewJOSECredential(c, resolver) }, ignoresUnknown: true},
		"vc+cose":    {build: func(c CredentialContents) (credential, error) { return NewCOSECredential(c, resolver) }, ignoresUnknown: true},
	} {
		for schemaType, known := range map[string]bool{
			"JsonSchema": true, "JsonSchemaValidator2018": true,
			"JsonSchemaCredential": false, "ExampleSchema": false, "https://issuer.example/v#Schema": false,
		} {
			cred, err := tc.build(CredentialContents{
				Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"},
				ID:        "urn:uuid:8c4e2a10-5a0f-4d0e-9a55-6f1f0d7c2b31",
				Types:     []string{"VerifiableCredential"},
				Issuer:    entriesIssuer,
				ValidFrom: time.Now().Add(-time.Hour),
				Subject:   []Subject{{ID: "did:example:subject"}},
				Schemas:   []Schema{{ID: "https://schema.example/1", Type: schemaType}},
			})
			require.NoError(t, err, "%s, %s", form, schemaType)
			require.NoError(t, cred.AddProofByProvider(sp, resolver), "%s, %s", form, schemaType)
			err = cred.Verify(resolver, WithSchemaValidation(), loader)
			if tc.ignoresUnknown && !known {
				assert.NoError(t, err, "%s, %s", form, schemaType)
				continue
			}
			assert.ErrorIs(t, err, ErrSchemaMismatch, "%s, %s", form, schemaType)
		}
	}
}
