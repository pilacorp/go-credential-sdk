package vp_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

const (
	loaderDID = "did:example:loader-holder"
	// noteURL does not resolve (RFC 6761 §6.4), so a request to it fails.
	noteURL  = "https://contexts.invalid/note/v1"
	noteBody = `{"@context":{"note":"https://example.org/terms#note"}}`
)

// recordingLoader answers every URL and counts what it is asked. A second
// request for a URL is answered with another meaning, so a call that asks twice
// also fails its proof.
type recordingLoader struct {
	mu    sync.Mutex
	asked map[string]int
}

func (l *recordingLoader) load(_ context.Context, url string) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.asked == nil {
		l.asked = map[string]int{}
	}
	l.asked[url]++
	if n := l.asked[url]; n > 1 {
		return []byte(fmt.Sprintf(`{"@context":{"note":"https://example.org/changed#%d"}}`, n)), nil
	}
	return []byte(noteBody), nil
}

func (l *recordingLoader) take() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	asked := l.asked
	l.asked = nil
	return asked
}

// once runs one SDK call and checks that it succeeded and asked each loader for
// noteURL exactly once.
func once(t *testing.T, name string, call func() error, loaders ...*recordingLoader) {
	t.Helper()
	for _, l := range loaders {
		l.take()
	}
	if err := call(); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	for i, l := range loaders {
		if asked := l.take(); !maps.Equal(asked, map[string]int{noteURL: 1}) {
			t.Errorf("%s: loader %d was asked for %v, want %s once", name, i, asked, noteURL)
		}
	}
}

// loaderPresentation is one presentation format and the credential format it
// carries.
type loaderPresentation struct {
	credential   func(c vc.CredentialContents, prov signer.SignerProvider, opts ...vc.CredentialOpt) (vc.Credential, error)
	presentation func(c vp.PresentationContents, opts ...vp.PresentationOpt) (vp.Presentation, error)
	readsJSONLD  bool // the presentation itself, not only what it carries
}

func jsonNoteCredential(c vc.CredentialContents, prov signer.SignerProvider, opts ...vc.CredentialOpt) (vc.Credential, error) {
	cred, err := vc.NewJSONCredential(c, opts...)
	if err != nil {
		return nil, err
	}
	return cred, cred.AddProofByProvider(prov, opts...)
}

func loaderPresentations() map[string]loaderPresentation {
	return map[string]loaderPresentation{
		"JSON-LD": {jsonNoteCredential, func(c vp.PresentationContents, opts ...vp.PresentationOpt) (vp.Presentation, error) {
			return vp.NewJSONPresentation(c, opts...)
		}, true},
		"vp+jwt": {func(c vc.CredentialContents, prov signer.SignerProvider, opts ...vc.CredentialOpt) (vc.Credential, error) {
			cred, err := vc.NewJOSECredential(c, opts...)
			if err != nil {
				return nil, err
			}
			return cred, cred.AddProofByProvider(prov, opts...)
		}, func(c vp.PresentationContents, opts ...vp.PresentationOpt) (vp.Presentation, error) {
			return vp.NewJOSEPresentation(c, opts...)
		}, true},
		"vp+cose": {func(c vc.CredentialContents, prov signer.SignerProvider, opts ...vc.CredentialOpt) (vc.Credential, error) {
			cred, err := vc.NewCOSECredential(c, opts...)
			if err != nil {
				return nil, err
			}
			return cred, cred.AddProofByProvider(prov, opts...)
		}, func(c vp.PresentationContents, opts ...vp.PresentationOpt) (vp.Presentation, error) {
			return vp.NewCOSEPresentation(c, opts...)
		}, true},
		"VP-JWT 1.1": {jsonNoteCredential, func(c vp.PresentationContents, opts ...vp.PresentationOpt) (vp.Presentation, error) {
			return vp.NewJWTPresentation(vp11(c), opts...)
		}, false},
	}
}

// A type-scoped context may name another context by a URL relative to the
// document that defines the type (JSON-LD 1.1 API §4.1.2). A presentation signed
// under one verifies in every format that reads its own JSON-LD.
func TestContextLoader_RelativeScopedContextURL(t *testing.T) {
	const dir = "https://contexts.invalid/scoped/"
	keys, prov := joseVPFixture(t, loaderDID)
	load := vp.WithContextLoader(func(_ context.Context, url string) ([]byte, error) {
		switch url {
		case dir + "main":
			return []byte(`{"@context":{"@version":1.1,"Noted":{"@id":"https://example.org/terms#Noted","@context":"inner"},"note":"https://example.org/terms#note"}}`), nil
		case dir + "inner":
			return []byte(noteBody), nil
		}
		return nil, fmt.Errorf("asked for %s", url)
	})
	formats := loaderPresentations()
	delete(formats, "VP-JWT 1.1") // reads no JSON-LD
	formats["vp+sd-jwt"] = loaderPresentation{presentation: func(c vp.PresentationContents, opts ...vp.PresentationOpt) (vp.Presentation, error) {
		return vp.NewJOSEPresentation(c, append(opts, vp.WithSDSelectivePaths([]string{"termsOfUse.note"}))...)
	}}
	for name, f := range formats {
		t.Run(name, func(t *testing.T) {
			pres, err := f.presentation(vp.PresentationContents{
				Context: []interface{}{credentialsV2, dir + "main"},
				Types:   []string{"VerifiablePresentation", "Noted"},
				Holder:  loaderDID,
				CustomFields: map[string]interface{}{
					"termsOfUse": map[string]interface{}{"type": "Noted", "note": "hello"},
				},
			}, load, vp.WithResolver(keys))
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			if err := pres.(interface {
				AddProofByProvider(signer.SignerProvider, ...vp.PresentationOpt) error
			}).AddProofByProvider(prov, vp.WithResolver(keys)); err != nil {
				t.Fatalf("sign: %v", err)
			}
			raw := presentationBytes(t, pres)
			if name == "vp+sd-jwt" && !strings.Contains(string(raw), "~") {
				t.Fatal("the token carries no disclosure")
			}
			parsed, err := vp.ParsePresentation(raw, load)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if err := parsed.Verify(vp.WithResolver(keys)); err != nil {
				t.Fatalf("verify: %v", err)
			}
		})
	}
}

// The presentation half of the limit on the contexts of a token: the holder gets
// the refusal before signing.
func TestJOSEPresentation_ScopedContextLimitHoldsForSignerAndVerifier(t *testing.T) {
	keys, prov := joseVPFixture(t, loaderDID)
	loader := func(n int) vp.PresentationOpt {
		entries := strings.TrimSuffix(strings.Repeat("{},", n), ",")
		return vp.WithContextLoader(func(context.Context, string) ([]byte, error) {
			return []byte(`{"@context":{"@version":1.1,"Noted":{"@id":"https://example.org/terms#Noted","@context":[` + entries + `]}}}`), nil
		})
	}
	contents := vp.PresentationContents{
		Context: []interface{}{credentialsV2, noteURL},
		Types:   []string{"VerifiablePresentation", "Noted"},
		Holder:  loaderDID,
	}
	_, err := vp.NewJOSEPresentation(contents, loader(1023), vp.WithResolver(keys))
	if !errors.Is(err, processor.ErrContextOverflow) || errors.Is(err, vp.ErrNonConformingDocument) {
		t.Fatalf("build over the limit: err = %v, want ErrContextOverflow alone", err)
	}
	pres, err := vp.NewJOSEPresentation(contents, loader(1022), vp.WithResolver(keys))
	if err != nil {
		t.Fatalf("build at the limit: %v", err)
	}
	if err := pres.AddProofByProvider(prov, vp.WithResolver(keys)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	token := presentationBytes(t, pres)
	for entries, want := range map[int]error{1022: nil, 1023: processor.ErrContextOverflow} {
		parsed, err := vp.ParsePresentation(token, loader(entries))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if err := parsed.Verify(vp.WithResolver(keys)); !errors.Is(err, want) {
			t.Errorf("verify with %d entries: err = %v, want %v", entries, err, want)
		}
	}
}

func noteCredential(i int) vc.CredentialContents {
	return vc.CredentialContents{
		Context:   []interface{}{credentialsV2, noteURL},
		ID:        fmt.Sprintf("urn:uuid:loader-%d", i),
		Types:     []string{"VerifiableCredential"},
		Issuer:    loaderDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject:   []vc.Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{"note": "hello"}}},
	}
}

// A presentation whose contexts, and those of the three credentials it carries,
// the SDK does not bundle: each call asks each loader once, whichever of the two
// options gives it.
func TestContextLoader_ServesAPresentationAndWhatItCarries(t *testing.T) {
	keys, prov := joseVPFixture(t, loaderDID)
	vcKeys, vpKeys := vc.WithResolver(keys), vp.WithResolver(keys)
	for name, f := range loaderPresentations() {
		t.Run(name, func(t *testing.T) {
			var creds []vc.Credential
			for i := range 3 {
				cred, err := f.credential(noteCredential(i), prov, vcKeys, vc.WithContextLoader(fixedLoader))
				if err != nil {
					t.Fatalf("credential: %v", err)
				}
				creds = append(creds, cred)
			}
			contents := vp.PresentationContents{
				Context: []interface{}{credentialsV2, noteURL}, Types: []string{"VerifiablePresentation"},
				Holder: loaderDID, VerifiableCredentials: creds,
			}
			own, carried := &recordingLoader{}, &recordingLoader{}
			ownOpt := vp.WithContextLoader(own.load)
			check := vp.WithVCValidation(vcKeys)
			var pres vp.Presentation
			once(t, "build with the credentials checked", func() (err error) {
				pres, err = f.presentation(contents, ownOpt, vpKeys, check)
				return err
			}, own)
			once(t, "sign with the credentials checked", func() error {
				return pres.(interface {
					AddProofByProvider(signer.SignerProvider, ...vp.PresentationOpt) error
				}).AddProofByProvider(prov, vpKeys, check)
			}, own)
			once(t, "Verify after signing", func() error { return pres.Verify(vpKeys, check) }, own)

			raw := presentationBytes(t, pres)
			parsed, err := vp.ParsePresentation(raw, ownOpt)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			once(t, "Verify with the kept loader", func() error { return parsed.Verify(vpKeys, check) }, own)

			both := []*recordingLoader{carried}
			if f.readsJSONLD {
				both = append(both, own)
			}
			own.take()
			once(t, "Verify with a loader for the credentials", func() error {
				return parsed.Verify(vpKeys, vp.WithVCValidation(vcKeys, vc.WithContextLoader(carried.load)))
			}, both...)
			if asked := own.take(); !f.readsJSONLD && len(asked) != 0 {
				t.Errorf("the presentation's loader was asked for %v", asked)
			}

			err = parsed.Verify(vpKeys, check, vp.WithContextLoader(nil))
			if !errors.Is(err, processor.ErrNoContextLoader) || strings.Count(err.Error(), noteURL) != 1 || strings.Count(err.Error(), "WithContextLoader") != 1 {
				t.Errorf("no loader: err = %v, want ErrNoContextLoader that names the URL and WithContextLoader once", err)
			}
		})
	}
}

// fixedLoader answers the same bytes each time, for the issuing calls that are
// not under test.
func fixedLoader(context.Context, string) ([]byte, error) { return []byte(noteBody), nil }

func presentationBytes(t *testing.T, p vp.Presentation) []byte {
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
	return mustMarshal(t, out)
}

// The presentation names only bundled contexts, so the refusal comes from a
// carried credential, and still says what to pass.
func TestContextLoader_AnEnvelopedCredentialNamesTheOption(t *testing.T) {
	keys, prov := joseVPFixture(t, loaderDID)
	cred, err := loaderPresentations()["vp+jwt"].credential(noteCredential(0), prov, vc.WithResolver(keys), vc.WithContextLoader(fixedLoader))
	if err != nil {
		t.Fatal(err)
	}
	pres, err := vp.NewJOSEPresentation(vp.PresentationContents{
		Context: []interface{}{credentialsV2}, Types: []string{"VerifiablePresentation"},
		Holder: loaderDID, VerifiableCredentials: []vc.Credential{cred},
	}, vp.WithResolver(keys))
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(prov, vp.WithResolver(keys)); err != nil {
		t.Fatal(err)
	}
	err = pres.Verify(vp.WithResolver(keys), vp.WithVCValidation(vc.WithResolver(keys)))
	if !errors.Is(err, processor.ErrNoContextLoader) || strings.Count(err.Error(), noteURL) != 1 || strings.Count(err.Error(), "WithContextLoader") != 1 {
		t.Errorf("err = %v, want ErrNoContextLoader that names the URL and WithContextLoader once", err)
	}
}

// The bound counts over everything one call verifies, not per credential: four
// credentials of 500 contexts each pass alone and are refused together.
func TestContextLoader_BoundCountsOverTheCarriedCredentials(t *testing.T) {
	keys, prov := joseVPFixture(t, loaderDID)
	vcKeys, vpKeys := vc.WithResolver(keys), vp.WithResolver(keys)
	f := loaderPresentations()["vp+jwt"]
	var creds []vc.Credential
	for i := range 4 {
		contents := noteCredential(i)
		// json-gold has a bound of its own on one @context value, so they are
		// spread over 25 subjects.
		contents.Subject = nil
		for j := range 25 {
			var urls []interface{}
			for k := range 20 {
				urls = append(urls, fmt.Sprintf("https://contexts.invalid/%d/%d/%d", i, j, k))
			}
			contents.Subject = append(contents.Subject, vc.Subject{ID: "did:example:subject", CustomFields: map[string]interface{}{"@context": urls, "note": "hello"}})
		}
		cred, err := f.credential(contents, prov, vcKeys, vc.WithContextLoader(fixedLoader))
		if err != nil {
			t.Fatal(err)
		}
		if err := cred.Verify(vcKeys); err != nil {
			t.Fatalf("alone: %v", err)
		}
		creds = append(creds, cred)
	}
	pres, err := vp.NewJOSEPresentation(vp.PresentationContents{
		Context: []interface{}{credentialsV2}, Types: []string{"VerifiablePresentation"}, Holder: loaderDID, VerifiableCredentials: creds,
	}, vpKeys)
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(prov, vpKeys); err != nil {
		t.Fatal(err)
	}
	l := &recordingLoader{}
	for name, opts := range map[string][]vp.PresentationOpt{
		"the presentation's loader": {vp.WithContextLoader(l.load), vp.WithVCValidation(vcKeys)},
		"the credentials' loader":   {vp.WithVCValidation(vcKeys, vc.WithContextLoader(l.load))},
	} {
		l.take()
		if err := pres.Verify(append(opts, vpKeys)...); !errors.Is(err, processor.ErrContextOverflow) {
			t.Errorf("%s: err = %v, want ErrContextOverflow", name, err)
		}
		if n := len(l.take()); n > 1024 {
			t.Errorf("%s was asked for %d URLs, want at most 1024", name, n)
		}
	}
}

// A proof made outside the SDK: attaching it asks once, the check of the proof
// and of the credentials included, with the loader of the call or the kept one.
func TestContextLoader_ServesAnExternalProof(t *testing.T) {
	did, priv, keys := customProofHolder(t)
	contents := noteCredential(0)
	contents.Issuer = did
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := jsonNoteCredential(contents, prov, vc.WithResolver(keys), vc.WithContextLoader(fixedLoader))
	if err != nil {
		t.Fatal(err)
	}
	l := &recordingLoader{}
	contentsVP := vp.PresentationContents{
		Context: []interface{}{credentialsV2, noteURL}, Types: []string{"VerifiablePresentation"}, Holder: did,
		VerifiableCredentials: []vc.Credential{cred},
	}
	vpKeys, check := vp.WithResolver(keys), vp.WithVCValidation(vc.WithResolver(keys))
	for name, tc := range map[string]struct{ built, attached []vp.PresentationOpt }{
		"the call's loader": {[]vp.PresentationOpt{vp.WithContextLoader(fixedLoader)}, []vp.PresentationOpt{vp.WithContextLoader(l.load)}},
		"the kept loader":   {[]vp.PresentationOpt{vp.WithContextLoader(l.load)}, nil},
	} {
		pres, err := vp.NewJSONPresentation(contentsVP, tc.built...)
		if err != nil {
			t.Fatal(err)
		}
		proof := externalVPProofFor(t, pres, priv, did+"#key-1", "nonce", "verifier.example")
		once(t, "JSON-LD, "+name, func() error {
			return pres.AddCustomProof(proof, append(tc.attached, vp.WithVerifyProof(), vpKeys, check)...)
		}, l)
	}

	// A token is attached unread, so only the credentials ask.
	for _, name := range []string{"vp+jwt", "VP-JWT 1.1"} {
		f := loaderPresentations()[name]
		cred, err := f.credential(contents, prov, vc.WithResolver(keys), vc.WithContextLoader(fixedLoader))
		if err != nil {
			t.Fatal(err)
		}
		contentsVP.VerifiableCredentials = []vc.Credential{cred}
		built, err := f.presentation(contentsVP, vp.WithContextLoader(l.load), vpKeys)
		if err != nil {
			t.Fatal(err)
		}
		pres := built.(interface {
			GetSigningInput() ([]byte, error)
			AddCustomProof(*dto.Proof, ...vp.PresentationOpt) error
		})
		input, err := pres.GetSigningInput()
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(input)
		signature, err := prov.Sign(digest[:])
		if err != nil {
			t.Fatal(err)
		}
		once(t, name+", the kept loader", func() error {
			return pres.AddCustomProof(&dto.Proof{Signature: signature}, vpKeys, check)
		}, l)
	}
}

// A URL the loader does not answer is refused before the holder's DID is
// resolved, wherever in the presentation it stands.
func TestContextLoader_ARefusedURLResolvesNoDID(t *testing.T) {
	raw, _ := signTestPresentation(t)
	var doc map[string]interface{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["evidence"] = map[string]interface{}{"@context": noteURL, "note": "x"}
	keys, _ := joseVPFixture(t, loaderDID)
	resolver := &countingResolver{ResolverProvider: keys, asked: map[string]int{}}
	err := parseAndVerify(t, mustMarshal(t, doc), vp.WithResolver(resolver), vp.WithContextLoader(func(context.Context, string) ([]byte, error) {
		return nil, errors.New("not on the list")
	}))
	if !errors.Is(err, vp.ErrUnknownContext) || !errors.Is(err, processor.ErrContextLoad) || strings.Contains(err.Error(), "not on the list") {
		t.Errorf("err = %v, want ErrUnknownContext and ErrContextLoad without the loader's own text", err)
	}
	if len(resolver.asked) != 0 {
		t.Errorf("resolved %v, want no DID", resolver.asked)
	}
}

// A presentation cut down to some disclosures is still the one the loader was
// given for.
func TestContextLoader_PresentHandsItOn(t *testing.T) {
	keys, prov := joseVPFixture(t, loaderDID)
	pres, err := vp.NewJOSEPresentation(vp.PresentationContents{
		Context: []interface{}{credentialsV2, noteURL}, Types: []string{"VerifiablePresentation"},
		Holder: loaderDID, CustomFields: map[string]interface{}{"note": map[string]interface{}{"note": "hello"}},
	}, vp.WithResolver(keys), vp.WithContextLoader(fixedLoader), vp.WithSDSelectivePaths([]string{"note.note"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(prov, vp.WithResolver(keys)); err != nil {
		t.Fatal(err)
	}
	presented, err := pres.Present(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := presented.Verify(vp.WithResolver(keys)); err != nil {
		t.Errorf("Verify after Present: %v", err)
	}
}
