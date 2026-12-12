package vp_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// VCDM 1.1 §4.3 and 2.0 §4.13: a presentation's type includes
// VerifiablePresentation, on the JSON-LD and VC 1.1 JWT routes as on the others.
func TestParsePresentation_TypeNamesAPresentation(t *testing.T) {
	seg := func(v interface{}) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	for _, tc := range []struct {
		name   string
		typ    interface{} // nil leaves type out
		accept bool
	}{
		{"array", []string{"VerifiablePresentation"}, true},
		{"string", "VerifiablePresentation", true},
		{"beside a narrower type", []string{"LoginPresentation", "VerifiablePresentation"}, true},
		{"narrower type alone", []string{"LoginPresentation"}, false},
		{"a credential", []string{"VerifiableCredential"}, false},
		{"both kinds", []string{"VerifiablePresentation", "VerifiableCredential"}, false},
		{"a number", 1, false},
		{"absent", nil, false},
	} {
		body := map[string]interface{}{"@context": []string{"https://www.w3.org/2018/credentials/v1"}, "holder": "did:example:a"}
		if tc.typ != nil {
			body["type"] = tc.typ
		}
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		_, jsonErr := vp.ParseJSONPresentation(raw)
		_, jwtErr := vp.ParseJWTPresentation(seg(map[string]string{"typ": "JWT", "alg": "ES256"}) + "." +
			seg(map[string]interface{}{"iss": "did:example:a", "vp": body}) + "." + strings.Repeat("A", 86))
		for route, err := range map[string]error{"JSON-LD": jsonErr, "VC 1.1 JWT": jwtErr} {
			if tc.accept != (err == nil) || !tc.accept && !errors.Is(err, jose.ErrMalformed) {
				t.Errorf("%s, %s: err = %v, want accepted = %v", tc.name, route, err, tc.accept)
			}
		}
	}
}

func TestNewJSONPresentation_TypeNamesAPresentation(t *testing.T) {
	contents := vp.PresentationContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
		Holder:  "did:example:a",
	}
	for _, types := range [][]string{nil, {"LoginPresentation"}} {
		contents.Types = types
		if _, err := vp.NewJSONPresentation(contents); !errors.Is(err, jose.ErrMalformed) {
			t.Errorf("types %v: err = %v, want the type refused", types, err)
		}
	}
	contents.Types = []string{"LoginPresentation", "VerifiablePresentation"}
	if _, err := vp.NewJSONPresentation(contents); err != nil {
		t.Errorf("both types: %v", err)
	}
}
