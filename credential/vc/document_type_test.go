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
func TestParseCredential_TypeNamesACredential(t *testing.T) {
	s := newAudSigner(t, "did:example:document-type")
	header := map[string]interface{}{"typ": "JWT", "alg": "ES256K"}
	for _, tc := range []struct {
		name   string
		typ    interface{}
		accept bool
	}{
		{"array", []string{"VerifiableCredential"}, true},
		{"string", "VerifiableCredential", true},
		{"beside a narrower type", []string{"EmployeeCredential", "VerifiableCredential"}, true},
		{"narrower type alone", []string{"EmployeeCredential"}, false},
		{"another case", []string{"verifiableCredential"}, false},
		{"a presentation", []string{"VerifiablePresentation"}, false},
		{"both kinds", []string{"VerifiableCredential", "VerifiablePresentation"}, false},
		{"a number", 1, false},
		{"an object", map[string]string{"VerifiableCredential": ""}, false},
	} {
		payload := vc11Payload("did:example:document-type")
		body := payload["vc"].(map[string]interface{})
		body["type"] = tc.typ
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		_, jsonErr := vc.ParseJSONCredential(raw)
		_, jwtErr := vc.ParseJWTCredential(s.signWithHeader(t, header, payload))
		for route, err := range map[string]error{"JSON-LD": jsonErr, "VC 1.1 JWT": jwtErr} {
			if tc.accept != (err == nil) || !tc.accept && !errors.Is(err, jose.ErrMalformed) {
				t.Errorf("%s, %s: err = %v, want accepted = %v", tc.name, route, err, tc.accept)
			}
		}
	}

	payload := vc11Payload("did:example:document-type")
	delete(payload["vc"].(map[string]interface{}), "type")
	if _, err := vc.ParseJWTCredential(s.signWithHeader(t, header, payload)); !errors.Is(err, jose.ErrMalformed) {
		t.Errorf("VC 1.1 JWT without a type: err = %v, want jose.ErrMalformed", err)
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
