package vc_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// "" is the JSON Pointer to the whole document (RFC 6901 §5): mandatory, it
// leaves the holder nothing to withhold; selective, it reveals everything.
func TestECDSASD_EmptyPathIsTheWholeDocument(t *testing.T) {
	s := newE2E(t)
	prov, err := signer.NewP256Provider(s.issuerPriv)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(mandatory ...string) (*vc.ECDSASDCredential, error) {
		t.Helper()
		base, err := vc.ParseECDSASDCredential(e2eCredentialJSON())
		if err != nil {
			t.Fatal(err)
		}
		return base, base.AddProofByProvider(prov, mandatory, vc.WithResolver(s.resolver))
	}
	var issued map[string]interface{}
	if err := json.Unmarshal(e2eCredentialJSON(), &issued); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                 string
		mandatory, selective []string
		whole                bool
	}{
		{"mandatory", []string{""}, nil, true},
		{"selective", []string{"/issuer"}, []string{""}, true},
		{"neither", []string{"/issuer"}, []string{"/credentialSubject/name"}, false},
	} {
		base, err := sign(tc.mandatory...)
		if err != nil {
			t.Fatalf("%s: sign: %v", tc.name, err)
		}
		derived, err := base.Derive(tc.selective)
		if err != nil {
			t.Fatalf("%s: derive: %v", tc.name, err)
		}
		if err := derived.Verify(vc.WithResolver(s.resolver)); err != nil {
			t.Errorf("%s: the derived credential: %v", tc.name, err)
		}
		raw, err := derived.GetContents()
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]interface{}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		delete(got, "proof")
		if whole := reflect.DeepEqual(got, issued); whole != tc.whole {
			t.Errorf("%s: holds the whole credential = %v, want %v: %s", tc.name, whole, tc.whole, raw)
		}
	}
	if _, err := sign("/issuer", "/validUntil"); err == nil || !strings.Contains(err.Error(), "JSON pointer") {
		t.Errorf("a mandatory path the credential does not have: err = %v, want signing refused", err)
	}
}
