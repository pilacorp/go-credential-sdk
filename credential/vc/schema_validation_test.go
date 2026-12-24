package vc_test

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

const (
	schemaRootURL = "https://contexts.invalid/schema.json"
	schemaRefURL  = "https://contexts.invalid/defs.json"
)

func schemaDoc(id string, resources ...interface{}) map[string]interface{} {
	doc := digestDoc(resources...)
	doc["credentialSchema"] = map[string]interface{}{"id": id, "type": "JsonSchema"}
	return doc
}

// The credential names the schema, so until its proof holds a stranger chooses
// what the verifier reads.
func TestSchemaValidation_ReadsNothingBeforeTheProof(t *testing.T) {
	is := newDigestIssuer(t)
	const schema = `{"required":["absent"]}`
	is.sign["VC 1.1 JWT"] = func(t *testing.T, doc map[string]interface{}) vc.Credential {
		doc["issuer"], doc["@context"] = expiryTestDID, []interface{}{"https://www.w3.org/2018/credentials/v1"}
		doc["issuanceDate"] = "2026-01-01T00:00:00Z"
		token, _ := signExpiryJWT(t, map[string]interface{}{"iss": expiryTestDID, "vc": doc})
		cred, err := vc.ParseCredential([]byte(token))
		if err != nil {
			t.Fatal(err)
		}
		return cred
	}
	for name, sign := range is.sign {
		t.Run(name, func(t *testing.T) {
			var reads atomic.Int32
			load := vc.WithSchemaLoader(func(string) ([]byte, error) {
				reads.Add(1)
				return []byte(schema), nil
			})
			cred := sign(t, schemaDoc(schemaRootURL, related(schemaRootURL, "digestSRI", sri256(schema))))
			_, otherKey := loaderKey(t)
			stranger := vc.WithResolver(resolvers{loaderDID: otherKey, expiryTestDID: otherKey})
			err := cred.Verify(stranger, vc.WithSchemaValidation(), load)
			if err == nil || strings.Contains(err.Error(), "validate credential") || reads.Load() != 0 {
				t.Errorf("proof does not hold: err = %v after %d reads, want the proof's error and none", err, reads.Load())
			}
			err = cred.Verify(is.resolver, vc.WithSchemaValidation(), load)
			if err == nil || !strings.Contains(err.Error(), `validate credential: credential validation failed: "": required "absent"`) || reads.Load() != 1 {
				t.Errorf("proof holds: err = %v after %d reads, want the schema's error and one", err, reads.Load())
			}
		})
	}
}

// A schema reached by $ref is read like the one the credential names: by the
// caller's loader, under the digest stated for it.
func TestSchemaValidation_RefGoesThroughTheLoader(t *testing.T) {
	is := newDigestIssuer(t)
	const (
		root = `{"allOf":[{"$ref":"defs.json"}]}`
		defs = `{"type":"object","required":["issuer"]}`
	)
	down := errors.New("down")
	for name, tc := range map[string]struct {
		digest string
		err    error // of the loader, for the $ref
		want   error
	}{
		"right digest": {digest: sri256(defs)},
		"wrong digest": {digest: wrongSRI, want: vc.ErrRelatedResourceMismatch},
		"loader fails": {digest: sri256(defs), err: down, want: down},
	} {
		t.Run(name, func(t *testing.T) {
			load := vc.WithSchemaLoader(func(url string) ([]byte, error) {
				switch url {
				case schemaRootURL:
					return []byte(root), nil
				case schemaRefURL:
					return []byte(defs), tc.err
				}
				return nil, errors.New("not expected: " + url)
			})
			cred := is.sign["vc+jwt"](t, schemaDoc(schemaRootURL, related(schemaRefURL, "digestSRI", tc.digest)))
			if err := cred.Verify(is.resolver, vc.WithSchemaValidation(), load); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// The credential chose the URL: without a loader nothing is read.
func TestSchemaValidation_NeedsALoader(t *testing.T) {
	is := newDigestIssuer(t)
	cred := is.sign["vc+jwt"](t, schemaDoc(schemaRootURL))
	if err := cred.Verify(is.resolver, vc.WithSchemaValidation()); !errors.Is(err, vc.ErrNoSchemaLoader) {
		t.Errorf("Verify: err = %v, want ErrNoSchemaLoader", err)
	}
	raw, err := cred.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	token := []byte(raw.(string))
	if _, err := vc.ParseCredentialWithValidation(token, is.resolver, is.load); !errors.Is(err, vc.ErrNoSchemaLoader) {
		t.Errorf("ParseCredentialWithValidation: err = %v, want ErrNoSchemaLoader", err)
	}
	load := vc.WithSchemaLoader(func(string) ([]byte, error) { return []byte(`{"required":["issuer"]}`), nil })
	if _, err := vc.ParseCredentialWithValidation(token, is.resolver, is.load, load); err != nil {
		t.Errorf("ParseCredentialWithValidation with a loader: %v", err)
	}
}

// Failure and Indeterminate, VC JSON Schema §4.2.
func TestSchemaValidation_ErrSchemaMismatch(t *testing.T) {
	is := newDigestIssuer(t)
	cred := is.sign["vc+jwt"](t, schemaDoc(schemaRootURL))
	for schema, mismatch := range map[string]bool{`{"required":["absent"]}`: true, `{"type":"strin"}`: false} {
		err := cred.Verify(is.resolver, vc.WithSchemaValidation(), vc.WithSchemaLoader(func(string) ([]byte, error) { return []byte(schema), nil }))
		if err == nil || errors.Is(err, vc.ErrSchemaMismatch) != mismatch {
			t.Errorf("%s: err = %v, want ErrSchemaMismatch: %v", schema, err, mismatch)
		}
	}
}
