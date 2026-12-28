package verificationmethod

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/jose"
)

// A struct that embeds a nil pointer to one of these types was read by v1.15.1.
// It is an error now, not a panic.
func TestUnmarshalJSON_EmbeddedNilPointer(t *testing.T) {
	for name, into := range map[string]any{
		"JWK":                     &struct{ *JWK }{},
		"VerificationMethodEntry": &struct{ *VerificationMethodEntry }{},
		"DIDDocument":             &struct{ *DIDDocument }{},
	} {
		if err := json.Unmarshal([]byte(`{"id":"did:example:1"}`), into); !errors.Is(err, jose.ErrInvalidArgument) {
			t.Errorf("%s: err = %v, want ErrInvalidArgument", name, err)
		}
		if err := json.Unmarshal([]byte("null"), into); err != nil {
			t.Errorf("%s: null: %v", name, err)
		}
	}
}

// JSON null leaves the value as it is, as v1.15.1 did.
func TestUnmarshalJSON_Null(t *testing.T) {
	key := JWK{Kty: "EC", Crv: "P-256"}
	if err := json.Unmarshal([]byte("null"), &key); err != nil || key != (JWK{Kty: "EC", Crv: "P-256"}) {
		t.Errorf("JWK: %+v, %v", key, err)
	}
	entry := VerificationMethodEntry{ID: "did:example:1#k"}
	if err := json.Unmarshal([]byte("null"), &entry); err != nil || entry != (VerificationMethodEntry{ID: "did:example:1#k"}) {
		t.Errorf("VerificationMethodEntry: %+v, %v", entry, err)
	}
}
