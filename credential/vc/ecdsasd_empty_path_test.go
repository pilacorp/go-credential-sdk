package vc_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// An empty path is what a setting nobody filled in holds. RFC 6901 §5 reads it
// as the whole document, so a holder would disclose every claim unasked.
func TestECDSASD_EmptyPathIsRefused(t *testing.T) {
	s := newE2E(t)
	issued := issueBase(t, s)
	contents := func(c vc.Credential) []byte {
		t.Helper()
		raw, err := c.GetContents()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for name, paths := range map[string][]string{
		"alone":                 {""},
		"first":                 {"", "/validFrom"},
		"last":                  {"/validFrom", ""},
		"between valid paths":   {"/validFrom", "", "credentialSubject.name"},
		"beside a missing path": {"/validUntil", ""},
	} {
		t.Run("AddProofByProvider/"+name, func(t *testing.T) {
			base, err := vc.ParseECDSASDCredential(e2eCredentialJSON())
			if err != nil {
				t.Fatal(err)
			}
			before := contents(base)
			key := &countingSigner{}
			err = base.AddProofByProvider(key, paths, vc.WithResolver(s.resolver))
			if !errors.Is(err, jose.ErrInvalidArgument) || !strings.Contains(err.Error(), "top-level members") {
				t.Errorf("err = %v, want jose.ErrInvalidArgument that names the top-level members", err)
			}
			if key.calls != 0 {
				t.Errorf("the signer was called %d times, want 0", key.calls)
			}
			if after := contents(base); !bytes.Equal(before, after) {
				t.Errorf("the credential changed: %s", after)
			}
		})
		t.Run("Derive/"+name, func(t *testing.T) {
			base, err := vc.ParseECDSASDCredential(issued)
			if err != nil {
				t.Fatal(err)
			}
			derived, err := base.Derive(paths)
			if !errors.Is(err, jose.ErrInvalidArgument) || !strings.Contains(err.Error(), "top-level members") {
				t.Errorf("err = %v, want jose.ErrInvalidArgument that names the top-level members", err)
			}
			if derived != nil {
				t.Errorf("a credential came back: %s", contents(derived))
			}
		})
	}
}

// The way the error text gives for the whole credential.
func TestECDSASD_EveryTopLevelMemberIsTheWholeCredential(t *testing.T) {
	s := newE2E(t)
	prov, err := signer.NewP256Provider(s.issuerPriv)
	if err != nil {
		t.Fatal(err)
	}
	var issued map[string]interface{}
	if err := json.Unmarshal(e2eCredentialJSON(), &issued); err != nil {
		t.Fatal(err)
	}
	var every []string
	for name := range issued {
		every = append(every, "/"+name)
	}
	slices.Sort(every)
	for _, tc := range []struct {
		name                 string
		mandatory, selective []string
		whole                bool
	}{
		{"mandatory", every, nil, true},
		{"selective", []string{"/issuer"}, every, true},
		{"one claim", []string{"/issuer"}, []string{"/validFrom", "/credentialSubject/name"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := vc.ParseECDSASDCredential(e2eCredentialJSON())
			if err != nil {
				t.Fatal(err)
			}
			if err := base.AddProofByProvider(prov, tc.mandatory, vc.WithResolver(s.resolver)); err != nil {
				t.Fatal(err)
			}
			derived, err := base.Derive(tc.selective)
			if err != nil {
				t.Fatal(err)
			}
			if err := derived.Verify(vc.WithResolver(s.resolver)); err != nil {
				t.Errorf("the derived credential: %v", err)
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
				t.Errorf("holds the whole credential = %v, want %v: %s", whole, tc.whole, raw)
			}
		})
	}
}

func TestECDSASD_MandatoryPathTheCredentialLacksIsRefused(t *testing.T) {
	s := newE2E(t)
	prov, err := signer.NewP256Provider(s.issuerPriv)
	if err != nil {
		t.Fatal(err)
	}
	base, err := vc.ParseECDSASDCredential(e2eCredentialJSON())
	if err != nil {
		t.Fatal(err)
	}
	err = base.AddProofByProvider(prov, []string{"/issuer", "/validUntil"}, vc.WithResolver(s.resolver))
	if err == nil || !strings.Contains(err.Error(), "JSON pointer") {
		t.Errorf("err = %v, want signing refused", err)
	}
}
