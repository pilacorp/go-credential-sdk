package vp_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwttest"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
)

func notedContents(did string) vp.PresentationContents {
	return vpContentsWith(did, map[string]interface{}{"note": map[string]interface{}{"text": "n"}})
}

// signedInEveryForm returns one presentation per format, each signed by did's
// key-1 with challenge "nonce-1" and domain testVerifierAudience, and with extra
// passed to the signing call.
func signedInEveryForm(t *testing.T, did string, resolver vmpkg.ResolverProvider, prov signer.SignerProvider, extra ...vp.PresentationOpt) map[string]vp.Presentation {
	t.Helper()
	type signable interface {
		vp.Presentation
		AddProofByProvider(signer.SignerProvider, ...vp.PresentationOpt) error
	}
	note := notedContents(did)
	builders := map[string]func(...vp.PresentationOpt) (signable, error){
		"VP 1.1 JWT": func(o ...vp.PresentationOpt) (signable, error) { return vp.NewJWTPresentation(vp11(note), o...) },
		"vp+jwt":     func(o ...vp.PresentationOpt) (signable, error) { return vp.NewJOSEPresentation(note, o...) },
		"vp+sd-jwt": func(o ...vp.PresentationOpt) (signable, error) {
			return vp.NewJOSEPresentation(note, append(o, vp.WithSDSelectivePaths([]string{"note.text"}))...)
		},
		"vp+cose": func(o ...vp.PresentationOpt) (signable, error) { return vp.NewCOSEPresentation(note, o...) },
	}
	signing := append([]vp.PresentationOpt{vp.WithResolver(resolver), vp.WithChallenge("nonce-1"), vp.WithDomain(testVerifierAudience)}, extra...)
	signed := map[string]vp.Presentation{}
	for name, build := range builders {
		p, err := build(vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
		if err != nil {
			t.Fatalf("%s: build: %v", name, err)
		}
		if err := p.AddProofByProvider(prov, signing...); err != nil {
			t.Fatalf("%s: sign: %v", name, err)
		}
		signed[name] = p
	}
	p, err := vp.NewJSONPresentation(note)
	if err != nil {
		t.Fatalf("JSON-LD: build: %v", err)
	}
	if err := p.AddProofByProvider(prov, append(signing, vp.WithVerificationMethodKey("key-1"))...); err != nil {
		t.Fatalf("JSON-LD: sign: %v", err)
	}
	signed["JSON-LD"] = p
	return signed
}

// serialized returns p as a verifier receives it.
func serialized(t *testing.T, p vp.Presentation) []byte {
	t.Helper()
	out, err := p.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	switch v := out.(type) {
	case []byte:
		return v
	case string:
		return []byte(v)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// unresolvable fails the test when a DID is resolved.
type unresolvable struct{ t *testing.T }

func (r unresolvable) ResolveDocument(_ context.Context, did string) (*vmpkg.DIDDocument, error) {
	r.t.Errorf("resolved %s", did)
	return nil, context.Canceled
}

// An empty expected challenge or domain is a verifier that lost the one it
// issued or its own name. It is refused on every format, by Verify and by Parse,
// before a context is loaded or a DID resolved; it does not turn the check off.
func TestExpectations_EmptyIsRefused(t *testing.T) {
	const did = "did:example:vp-empty-expectation"
	resolver, prov := vpHolderFixture(t, did)
	domain := vp.WithExpectedDomain(testVerifierAudience)
	for _, tc := range []struct {
		name  string
		empty []vp.PresentationOpt
		given []vp.PresentationOpt
		text  string
		also  error // what the refusal wraps beside jose.ErrInvalidArgument
	}{
		{"challenge", []vp.PresentationOpt{vp.WithExpectedChallenge(""), domain}, []vp.PresentationOpt{vp.WithExpectedChallenge("nonce-1"), domain},
			"WithExpectedChallenge needs a non-empty challenge", jose.ErrInvalidArgument},
		{"domain", []vp.PresentationOpt{vp.WithExpectedDomain("")}, []vp.PresentationOpt{domain},
			"WithExpectedDomain was given an empty domain", vp.ErrAudienceUnbound},
		{"domain beside WithRequireAudience", []vp.PresentationOpt{vp.WithRequireAudience(), vp.WithExpectedDomain("")}, []vp.PresentationOpt{vp.WithRequireAudience(), domain},
			"WithExpectedDomain was given an empty domain", vp.ErrAudienceUnbound},
		{"domain beside an audience for the credentials", []vp.PresentationOpt{vp.WithVCValidation(vc.WithExpectedAudience(testVerifierAudience)), vp.WithExpectedDomain("")}, []vp.PresentationOpt{vp.WithVCValidation(vc.WithExpectedAudience(testVerifierAudience)), domain},
			"WithExpectedDomain was given an empty domain", vp.ErrAudienceUnbound},
	} {
		refused := func(err error) bool {
			return errors.Is(err, jose.ErrInvalidArgument) && errors.Is(err, tc.also) && strings.Contains(err.Error(), tc.text)
		}
		forms := signedInEveryForm(t, did, resolver, prov)
		raw, jwtProofResolver := jwtProof2020VP(t, did, map[string]interface{}{"nonce": "nonce-1", "aud": testVerifierAudience})
		jwtProof, err := vp.ParseJSONPresentation(raw)
		if err != nil {
			t.Fatal(err)
		}
		forms["JwtProof2020"] = jwtProof
		for form, p := range forms {
			t.Run(tc.name+"/"+form, func(t *testing.T) {
				resolver := resolver
				if form == "JwtProof2020" {
					resolver = jwtProofResolver
				}
				none := append([]vp.PresentationOpt{vp.WithResolver(unresolvable{t})}, tc.empty...)
				if err := p.Verify(none...); !refused(err) {
					t.Fatalf("verify = %v, want the empty value refused with ErrInvalidArgument", err)
				}
				if _, err := vp.ParsePresentation(serialized(t, p), none...); !refused(err) {
					t.Fatalf("parse = %v, want the empty value refused with ErrInvalidArgument", err)
				}
				if err := p.Verify(append([]vp.PresentationOpt{vp.WithResolver(resolver)}, tc.given...)...); err != nil {
					t.Fatalf("verify with the value: %v", err)
				}
			})
		}

		t.Run(tc.name+"/before a context is loaded", func(t *testing.T) {
			raw, err := forms["JSON-LD"].GetContents()
			if err != nil {
				t.Fatal(err)
			}
			unknown, err := vp.ParseJSONPresentation([]byte(strings.Replace(string(raw), `"@context":[`, `"@context":["https://example.com/unknown/v1",`, 1)))
			if err != nil {
				t.Fatal(err)
			}
			loaded := 0
			with := []vp.PresentationOpt{vp.WithResolver(resolver), vp.WithContextLoader(func(context.Context, string) ([]byte, error) {
				loaded++
				return []byte(`{"@context":{}}`), nil
			})}
			if err := unknown.Verify(append(with, tc.empty...)...); !refused(err) || loaded != 0 {
				t.Fatalf("verify = %v after %d context loads, want ErrInvalidArgument after none", err, loaded)
			}
			if err := unknown.Verify(append(with, tc.given...)...); err == nil || loaded == 0 {
				t.Fatalf("verify with the value = %v after %d context loads, want the loader asked", err, loaded)
			}
		})
	}
}

// What a verifier expects is no business of the holder: signing on every format,
// and attaching a proof signed elsewhere, ignore these options, empty or not.
func TestExpectations_IgnoredWhenSigning(t *testing.T) {
	const did = "did:example:vp-expectation-signing"
	resolver, prov := vpHolderFixture(t, did)
	verify := []vp.PresentationOpt{vp.WithResolver(resolver), vp.WithExpectedChallenge("nonce-1"), vp.WithExpectedDomain(testVerifierAudience)}
	for name, ignored := range map[string][]vp.PresentationOpt{
		"empty": {vp.WithRequireAudience(), vp.WithExpectedChallenge(""), vp.WithExpectedDomain("")},
		"given": {vp.WithExpectedChallenge("another"), vp.WithExpectedDomain("https://other.example")},
	} {
		t.Run(name, func(t *testing.T) {
			signed := signedInEveryForm(t, did, resolver, prov, ignored...)
			for form, p := range signed {
				if err := p.Verify(verify...); err != nil {
					t.Errorf("%s: verify what was signed: %v", form, err)
				}
			}

			var doc struct {
				Proof dto.Proof `json:"proof"`
			}
			if err := json.Unmarshal(serialized(t, signed["JSON-LD"]), &doc); err != nil {
				t.Fatal(err)
			}
			unsigned, err := vp.NewJSONPresentation(notedContents(did))
			if err != nil {
				t.Fatal(err)
			}
			if err := unsigned.AddCustomProof(&doc.Proof, append([]vp.PresentationOpt{vp.WithResolver(resolver)}, ignored...)...); err != nil {
				t.Fatalf("attach: %v", err)
			}
			if err := unsigned.Verify(verify...); err != nil {
				t.Fatalf("verify what was attached: %v", err)
			}

			token, err := vp.NewJOSEPresentation(notedContents(did), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver),
				vp.WithChallenge("nonce-1"), vp.WithDomain(testVerifierAudience))
			if err != nil {
				t.Fatal(err)
			}
			input, err := token.GetSigningInput()
			if err != nil {
				t.Fatal(err)
			}
			if err := token.AddCustomProof(&dto.Proof{Signature: jwttest.SignExternally(t, prov, string(input))},
				append([]vp.PresentationOpt{vp.WithResolver(resolver)}, ignored...)...); err != nil {
				t.Fatalf("vp+jwt: attach: %v", err)
			}
			if err := token.Verify(verify...); err != nil {
				t.Fatalf("vp+jwt: verify what was attached: %v", err)
			}
		})
	}
}

// A VC 1.1 presentation carries tokens as they are, so an unsigned one is
// refused while building, not by every verifier afterwards.
func TestJWTPresentation_RefusesAnUnsignedToken(t *testing.T) {
	const did = "did:example:vp-unsigned-token"
	resolver, prov := vpHolderFixture(t, did)
	opts := []vc.CredentialOpt{vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver)}
	type signable interface {
		vc.Credential
		AddProofByProvider(signer.SignerProvider, ...vc.CredentialOpt) error
	}
	for name, build := range map[string]func() (signable, error){
		"VC 1.1 JWT": func() (signable, error) { return vc.NewJWTCredential(vc11(joseVPCredentialContents(did)), opts...) },
		"vc+jwt":     func() (signable, error) { return vc.NewJOSECredential(joseVPCredentialContents(did), opts...) },
	} {
		t.Run(name, func(t *testing.T) {
			cred, err := build()
			if err != nil {
				t.Fatal(err)
			}
			present := func() error {
				contents := vp11(vpContentsWith(did, nil))
				contents.VerifiableCredentials = []vc.Credential{cred}
				_, err := vp.NewJWTPresentation(contents, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
				return err
			}
			if err := present(); err == nil || !strings.Contains(err.Error(), "credential at index 0: credential is not signed") {
				t.Fatalf("unsigned: err = %v, want it refused", err)
			}
			if err := cred.AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
				t.Fatal(err)
			}
			if err := present(); err != nil {
				t.Fatalf("signed: %v", err)
			}
		})
	}
}

// What the caller's options refuse is refused before the signer runs: an HSM
// or a wallet is not asked to sign a presentation the call then drops. The
// presentation keeps what it held.
func TestSigning_ChecksTheContentBeforeTheSigner(t *testing.T) {
	const did = "did:example:vp-check-first"
	resolver, _ := vpHolderFixture(t, did)
	expired := vpContentsWith(did, nil)
	expired.ValidUntil = expired.ValidUntil.AddDate(2019, 0, 0)
	type signable interface {
		vp.Presentation
		AddProofByProvider(signer.SignerProvider, ...vp.PresentationOpt) error
	}
	build := []vp.PresentationOpt{vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver)}
	for name, f := range map[string]func() (signable, error){
		"JSON-LD":    func() (signable, error) { return vp.NewJSONPresentation(expired) },
		"VP 1.1 JWT": func() (signable, error) { return vp.NewJWTPresentation(vp11(expired), build...) },
		"vp+jwt":     func() (signable, error) { return vp.NewJOSEPresentation(expired, build...) },
		"vp+cose":    func() (signable, error) { return vp.NewCOSEPresentation(expired, build...) },
	} {
		t.Run(name, func(t *testing.T) {
			p, err := f()
			if err != nil {
				t.Fatal(err)
			}
			before, err := p.GetContents()
			if err != nil {
				t.Fatal(err)
			}
			spy := &vpCountingSigner{}
			err = p.AddProofByProvider(spy, vp.WithResolver(resolver), vp.WithCheckExpiration(), vp.WithChallenge("nonce-1"))
			if err == nil || !strings.Contains(err.Error(), "expir") {
				t.Fatalf("sign = %v, want the expired presentation refused", err)
			}
			if spy.calls != 0 {
				t.Errorf("the signer ran %d time(s) before the refusal", spy.calls)
			}
			if after, err := p.GetContents(); err != nil || string(after) != string(before) {
				t.Errorf("the refused call changed the presentation: %s, %v; want %s", after, err, before)
			}
		})
	}
}

// As TestCredentialProofPinAndPurpose in package vc, for a presentation, whose
// purpose is authentication, and for the credentials it carries.
func TestPresentationProofPinAndPurpose(t *testing.T) {
	const did = "did:example:vp-pin-purpose"
	keys, prov := vpHolderFixture(t, did)
	resolver := vp.WithResolver(keys)
	bound := vp.WithExpectedDomain(testVerifierAudience)
	pin := func(fragment string) vp.PresentationOpt { return vp.WithProofVerificationMethod(did + "#" + fragment) }
	for name, p := range signedInEveryForm(t, did, keys, prov) {
		t.Run(name, func(t *testing.T) {
			token := name != "JSON-LD"
			for _, purpose := range []string{"", "authentication"} {
				if err := p.Verify(resolver, bound, vp.WithExpectedProofPurpose(purpose)); err != nil {
					t.Errorf("purpose %q: %v", purpose, err)
				}
				// Verify checks the proof by itself, so it takes the purpose
				// without another option; here it then misses the domain.
				if err := p.Verify(resolver, vp.WithExpectedProofPurpose(purpose)); errors.Is(err, vp.ErrOptionNotApplicable) {
					t.Errorf("purpose %q without an expected domain: %v", purpose, err)
				}
			}
			err := p.Verify(resolver, bound, vp.WithExpectedProofPurpose("assertionMethod"))
			if !errors.Is(err, jsonmap.ErrProofPurposeMismatch) || errors.Is(err, vp.ErrOptionNotApplicable) != token {
				t.Errorf("purpose assertionMethod: %v, want ErrProofPurposeMismatch, and ErrOptionNotApplicable: %v", err, token)
			}
			if err := p.Verify(resolver, bound, pin("key-9")); err == nil || errors.Is(err, vp.ErrOptionNotApplicable) != token {
				t.Errorf("pin to another key: %v, want a refusal, ErrOptionNotApplicable: %v", err, token)
			}
			if err := p.Verify(resolver, bound, pin("key-1")); (err != nil) != token || errors.Is(err, vp.ErrOptionNotApplicable) != token {
				t.Errorf("pin to the signing key: %v, want ErrOptionNotApplicable: %v", err, token)
			}
		})
	}

	cred, err := vc.NewJOSECredential(joseVPCredentialContents(did), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(keys))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(prov, vc.WithResolver(keys)); err != nil {
		t.Fatal(err)
	}
	contents := vpContentsWith(did, nil)
	contents.VerifiableCredentials = []vc.Credential{cred}
	p, err := vp.NewJOSEPresentation(contents, vp.WithVerificationMethodKey("key-1"), resolver)
	if err != nil {
		t.Fatal(err)
	}
	// The status check of a carried credential reads one already signed, so
	// signing the presentation takes the option a credential's own signing refuses.
	if err := p.AddProofByProvider(prov, resolver, vp.WithVCValidation(vc.WithCheckRevocation())); err != nil {
		t.Fatalf("sign with the status check of a carried credential: %v", err)
	}
	if err := p.Verify(resolver); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := p.Verify(resolver, vp.WithVCValidation(vc.WithProofVerificationMethod(did+"#key-1"))); !errors.Is(err, vc.ErrOptionNotApplicable) {
		t.Errorf("pin on a carried vc+jwt: %v, want ErrOptionNotApplicable", err)
	}
}
