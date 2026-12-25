package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// What the verifier of a presentation sets holds for the credentials in it,
// and a vc option in WithVCValidation overrides it.
func TestVerify_OptionsHoldForEmbeddedCredentials(t *testing.T) {
	const did = "did:example:option-reach"
	resolver, prov := joseVPFixture(t, did)
	ended := joseVPCredentialContents(did)
	ended.ValidFrom, ended.ValidUntil = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)

	token, err := vc.NewJOSECredential(ended, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	twoProofs, err := vc.NewJSONCredential(ended)
	if err != nil {
		t.Fatal(err)
	}
	if err := token.AddProofByProvider(prov); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := twoProofs.AddProofByProvider(prov, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver)); err != nil {
			t.Fatal(err)
		}
	}
	contents := joseVPContents(did)
	contents.VerifiableCredentials = []vc.Credential{token, twoProofs}
	pres, err := vp.NewJSONPresentation(contents)
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(prov, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver)); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		opts []vp.PresentationOpt
		want string // in the refusal; "" is accepted
	}{
		{"nothing set", nil, ""},
		{"expiration", []vp.PresentationOpt{vp.WithCheckExpiration()}, "credential at index 0: failed to check expiration: credential is expired"},
		{"expiration, not for the credentials", []vp.PresentationOpt{vp.WithCheckExpiration(), vp.WithVCValidation(vc.WithSkipExpirationCheck())}, ""},
		{"one proof", []vp.PresentationOpt{vp.WithMaxProofs(1)}, "credential at index 1"},
		{"one proof, two for the credentials", []vp.PresentationOpt{vp.WithMaxProofs(1), vp.WithVCValidation(vc.WithMaxProofs(2))}, ""},
	} {
		opts := append([]vp.PresentationOpt{vp.WithResolver(resolver), vp.WithVCValidation()}, tc.opts...)
		err := pres.Verify(opts...)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

// vc.WithBaseURL in WithVCValidation takes the place of the presentation's
// resolver, and ParsePresentationWithValidation takes the options a
// credential bound to a holder key needs.
func TestVerify_CredentialOptionsReplaceThePresentations(t *testing.T) {
	const did = "did:example:option-replace"
	resolver, prov := joseVPFixture(t, did)
	holder, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.NewJOSECredential(joseVPCredentialContents(did), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver), vc.WithConfirmationKey(&holder.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(prov); err != nil {
		t.Fatal(err)
	}
	contents := joseVPContents(did)
	contents.VerifiableCredentials = []vc.Credential{cred}
	pres, err := vp.NewJSONPresentation(contents)
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(prov, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver)); err != nil {
		t.Fatal(err)
	}
	raw, err := pres.GetContents()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := vp.ParsePresentationWithValidation(raw, vp.WithResolver(resolver)); !errors.Is(err, vp.ErrKeyBinding) {
		t.Errorf("no decision on key binding: err = %v, want ErrKeyBinding", err)
	}
	waived := vc.WithKBJWTNotRequired()
	if _, err := vp.ParsePresentationWithValidation(raw, vp.WithResolver(resolver), vp.WithVCValidation(waived)); err != nil {
		t.Errorf("WithKBJWTNotRequired: %v", err)
	}

	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { asked++; w.WriteHeader(http.StatusNotFound) }))
	defer srv.Close()
	err = pres.Verify(vp.WithResolver(resolver), vp.WithVCValidation(waived, vc.WithBaseURL(srv.URL)))
	if err == nil || asked == 0 {
		t.Errorf("vc.WithBaseURL: err = %v after %d requests to it, want its 404", err, asked)
	}
	asked = 0
	if err := pres.Verify(vp.WithResolver(resolver), vp.WithBaseURL(srv.URL), vp.WithVCValidation(waived)); err == nil || asked == 0 {
		t.Errorf("vp.WithBaseURL after vp.WithResolver: err = %v after %d requests to it, want its 404", err, asked)
	}
	if err := pres.Verify(vp.WithBaseURL(srv.URL), vp.WithResolver(resolver), vp.WithResolver(nil), vp.WithBaseURL(""), vp.WithVCValidation(waived, vc.WithResolver(nil), vc.WithBaseURL(""))); err != nil {
		t.Errorf("a later resolver, then nil and an empty base URL: %v", err)
	}

	// The credentials are read from the default of the presentation, not of vc.
	doc, err := resolver.ResolveDocument(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	answered := 0
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		answered++
		w.Header().Set("Content-Type", "application/did")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer good.Close()
	const sdkDefault = "https://api.ndadid.vn/api/v1/did"
	vc.Init(srv.URL)
	vp.Init(good.URL)
	defer func() { vc.Init(sdkDefault); vp.Init(sdkDefault) }()
	asked = 0
	if err := pres.Verify(vp.WithVCValidation(waived)); err != nil || asked != 0 || answered != 2 {
		t.Errorf("no source named: err = %v, %d requests to the default of vc and %d to that of vp, want 0 and 2", err, asked, answered)
	}

	if err := cred.Verify(waived); err == nil || asked != 1 {
		t.Errorf("a credential alone: err = %v after %d requests to the default of vc, want an error after 1", err, asked)
	}

	// An empty URL alone is a lost setting: no other source is asked instead.
	verify := func(vcOpt vc.CredentialOpt, opts ...vp.PresentationOpt) error {
		return pres.Verify(append(opts, vp.WithVCValidation(waived, vcOpt))...)
	}
	for name, tc := range map[string]struct {
		err  func() error
		read int // requests to the default for the DID of the presentation
	}{
		"the presentation": {func() error { return verify(vc.WithResolver(nil), vp.WithBaseURL("")) }, 0},
		"its credentials":  {func() error { return verify(vc.WithBaseURL("")) }, 1},
		"a credential":     {func() error { return cred.Verify(waived, vc.WithBaseURL("")) }, 0},
	} {
		asked, answered = 0, 0
		if err := tc.err(); !errors.Is(err, jose.ErrInvalidArgument) || asked != 0 || answered != tc.read {
			t.Errorf("an empty base URL alone, %s: err = %v after %d and %d requests to the defaults, want ErrInvalidArgument after 0 and %d", name, err, asked, answered, tc.read)
		}
	}
}
