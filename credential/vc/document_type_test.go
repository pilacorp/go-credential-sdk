package vc_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// VCDM 1.1 §4.3 and 2.0 §4.5: a credential's type includes
// VerifiableCredential, on the JSON-LD and VC 1.1 JWT routes as on the others.
// Verify holds it to that; a parse that verifies nothing refuses only a type
// that names a presentation.
func TestVerify_TypeNamesACredential(t *testing.T) {
	s := newAudSigner(t, "did:example:document-type")
	for _, tc := range []struct {
		name   string
		typ    interface{}
		names  bool // the type names a credential
		parses bool
	}{
		{"array", []string{"VerifiableCredential"}, true, true},
		{"string", "VerifiableCredential", true, true},
		{"beside a narrower type", []string{"EmployeeCredential", "VerifiableCredential"}, true, true},
		{"narrower type alone", []string{"EmployeeCredential"}, false, true},
		{"another case", []string{"verifiableCredential"}, false, true},
		{"a presentation", []string{"VerifiablePresentation"}, false, false},
		{"both kinds", []string{"VerifiableCredential", "VerifiablePresentation"}, false, false},
		{"a number", 1, false, true},
		{"an object", map[string]string{"VerifiableCredential": ""}, false, true},
	} {
		payload := vc11Payload("did:example:document-type")
		body := payload["vc"].(map[string]interface{})
		body["type"] = tc.typ
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		token := []byte(s.jws(t, "JWT", payload))
		for route, doc := range map[string][]byte{"JSON-LD": raw, "VC 1.1 JWT": token} {
			_, err := vc.ParseCredential(doc)
			if tc.parses != (err == nil) || !tc.parses && !errors.Is(err, vc.ErrNonConformingDocument) {
				t.Errorf("%s, %s: parse err = %v, want parsed = %v", tc.name, route, err, tc.parses)
			}
			// The JSON-LD document has no proof, so it never verifies: the type
			// must not be the reason when it names a credential.
			_, err = vc.ParseCredential(doc, vc.WithVerifyProof(), vc.WithResolver(s.resolver))
			if tc.names == errors.Is(err, vc.ErrNonConformingDocument) || (err == nil) != (tc.names && route == "VC 1.1 JWT") {
				t.Errorf("%s, %s: verify err = %v, want a type refusal = %v", tc.name, route, err, !tc.names)
			}
		}
	}

	payload := vc11Payload("did:example:document-type")
	delete(payload["vc"].(map[string]interface{}), "type")
	if _, err := vc.ParseJWTCredential(s.jws(t, "JWT", payload), vc.WithVerifyProof(), vc.WithResolver(s.resolver)); !errors.Is(err, vc.ErrNonConformingDocument) {
		t.Errorf("VC 1.1 JWT without a type: err = %v, want ErrNonConformingDocument", err)
	}
}

// A credential without one of the properties VCDM 2.0 §4 requires, or with an
// empty one, is malformed like one whose type names no credential.
func TestParseCredential_MissingPropertyIsMalformed(t *testing.T) {
	s := newAudSigner(t, "did:example:missing-property")
	doc := vc11Payload(s.did)["vc"].(map[string]interface{})
	doc["@context"] = []interface{}{"https://www.w3.org/2018/credentials/v1"}
	if _, err := vc.ParseJOSECredential(s.jws(t, "vc+jwt", doc)); !errors.Is(err, jose.ErrMalformed) {
		t.Errorf("vc+jwt under the v1 context: err = %v, want jose.ErrMalformed", err)
	}
	for _, name := range []string{"@context", "type", "issuer", "credentialSubject"} {
		for _, value := range []interface{}{nil, "", []interface{}{}} {
			doc := vc11Payload(s.did)["vc"].(map[string]interface{})
			doc["@context"] = []interface{}{"https://www.w3.org/ns/credentials/v2"}
			doc[name] = value
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := vc.ParseJSONCredential(raw); !errors.Is(err, jose.ErrMalformed) {
				t.Errorf("JSON-LD, %s = %#v: err = %v, want jose.ErrMalformed", name, value, err)
			}
			if _, err := vc.ParseJOSECredential(s.jws(t, "vc+jwt", doc)); !errors.Is(err, jose.ErrMalformed) {
				t.Errorf("vc+jwt, %s = %#v: err = %v, want jose.ErrMalformed", name, value, err)
			}
		}
	}
}

func TestNewCredential_TypeNamesACredential(t *testing.T) {
	contents := vc.CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
		Issuer:  "did:example:issuer",
		Types:   []string{"EmployeeCredential"},
		Subject: []vc.Subject{{ID: "did:example:subject"}},
	}
	if _, err := vc.NewJSONCredential(contents); !errors.Is(err, jose.ErrMalformed) {
		t.Errorf("NewJSONCredential: err = %v, want the type refused", err)
	}
	contents.Types = append(contents.Types, "VerifiableCredential")
	if _, err := vc.NewJSONCredential(contents); err != nil {
		t.Errorf("NewJSONCredential with both types: %v", err)
	}
}
