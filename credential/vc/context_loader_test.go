package vc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

const (
	loaderDID = "did:example:loader-issuer"
	// noteURL does not resolve (RFC 6761 §6.4), so a request to it fails.
	noteURL  = "https://contexts.invalid/note/v1"
	otherURL = "https://contexts.invalid/other/v1"
	noteBody = `{"@context":{"note":"https://example.org/terms#note"}}`
)

// recordingLoader answers from docs and counts what it is asked. A second
// request for a URL is answered with another meaning, so a call that asks twice
// also fails its proof.
type recordingLoader struct {
	docs map[string]string

	mu    sync.Mutex
	asked map[string]int
}

func newLoader(docs map[string]string) *recordingLoader {
	return &recordingLoader{docs: docs, asked: map[string]int{}}
}

func noteLoader() *recordingLoader { return newLoader(map[string]string{noteURL: noteBody}) }

func (l *recordingLoader) load(_ context.Context, url string) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked[url]++
	body, ok := l.docs[url]
	if !ok {
		return nil, errors.New("not served")
	}
	if n := l.asked[url]; n > 1 {
		return []byte(fmt.Sprintf(`{"@context":{"note":"https://example.org/changed#%d"}}`, n)), nil
	}
	return []byte(body), nil
}

// take returns what was asked since the last take.
func (l *recordingLoader) take() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	asked := l.asked
	l.asked = map[string]int{}
	return asked
}

// once runs one SDK call and checks that it succeeded and asked for noteURL
// exactly once.
func (l *recordingLoader) once(t *testing.T, name string, call func() error) {
	t.Helper()
	l.take()
	if err := call(); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if asked := l.take(); !maps.Equal(asked, map[string]int{noteURL: 1}) {
		t.Errorf("%s asked for %v, want %s once", name, asked, noteURL)
	}
}

func wantNoLoader(t *testing.T, name string, err error) {
	t.Helper()
	if !errors.Is(err, processor.ErrNoContextLoader) || !errors.Is(err, processor.ErrContextLoad) || errors.Is(err, vc.ErrNonConformingDocument) {
		t.Errorf("%s: err = %v, want ErrNoContextLoader and ErrContextLoad, not ErrNonConformingDocument", name, err)
		return
	}
	for _, want := range []string{noteURL, "WithContextLoader"} {
		if n := strings.Count(err.Error(), want); n != 1 {
			t.Errorf("%s: %q names %s %d times, want once", name, err, want, n)
		}
	}
}

func noteContents() vc.CredentialContents {
	return vc.CredentialContents{
		Context:   []interface{}{contextV2, noteURL},
		Types:     []string{"VerifiableCredential"},
		Issuer:    loaderDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject:   []vc.Subject{{ID: "did:example:holder", CustomFields: map[string]interface{}{"note": "hello"}}},
	}
}

// refusingResolver fails the test when a DID is resolved.
type refusingResolver struct{ t *testing.T }

func (r refusingResolver) ResolveDocument(_ context.Context, did string) (*vmpkg.DIDDocument, error) {
	r.t.Errorf("resolved %s", did)
	return nil, errors.New("not resolvable")
}

// loaderFormat builds, signs and parses a credential of one format, each step
// with its own options.
type loaderFormat struct {
	build func(c vc.CredentialContents, opts ...vc.CredentialOpt) (vc.Credential, error)
	sign  func(c vc.Credential, prov signer.SignerProvider, opts ...vc.CredentialOpt) error
}

func loaderFormats() map[string]loaderFormat {
	type signable interface {
		AddProofByProvider(signer.SignerProvider, ...vc.CredentialOpt) error
	}
	sign := func(c vc.Credential, prov signer.SignerProvider, opts ...vc.CredentialOpt) error {
		return c.(signable).AddProofByProvider(prov, opts...)
	}
	return map[string]loaderFormat{
		"ecdsa-rdfc-2019": {func(c vc.CredentialContents, opts ...vc.CredentialOpt) (vc.Credential, error) {
			return vc.NewJSONCredential(c, opts...)
		}, sign},
		"vc+jwt": {func(c vc.CredentialContents, opts ...vc.CredentialOpt) (vc.Credential, error) {
			return vc.NewJOSECredential(c, opts...)
		}, sign},
		"vc+sd-jwt": {func(c vc.CredentialContents, opts ...vc.CredentialOpt) (vc.Credential, error) {
			return vc.NewJOSECredential(c, append(opts, vc.WithSDSelectivePaths([]string{"credentialSubject.note"}))...)
		}, sign},
		"vc+cose": {func(c vc.CredentialContents, opts ...vc.CredentialOpt) (vc.Credential, error) {
			return vc.NewCOSECredential(c, opts...)
		}, sign},
	}
}

// scopedEntries is a loader of a context whose type Noted applies n scoped
// context entries.
func scopedEntries(n int) vc.CredentialOpt {
	entries := strings.TrimSuffix(strings.Repeat("{},", n), ",")
	return vc.WithContextLoader(func(context.Context, string) ([]byte, error) {
		return []byte(`{"@context":{"@version":1.1,"Noted":{"@id":"https://example.org/terms#Noted","@context":[` + entries + `]},"note":"https://example.org/terms#note"}}`), nil
	})
}

// Finding the claims of a token takes at most 1024 contexts, the loaded ones
// included. An issuer gets the refusal before its signer runs, not from the
// first verifier.
func TestJOSECredential_ScopedContextLimitHoldsForSignerAndVerifier(t *testing.T) {
	priv, keys := loaderKey(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	contents := noteContents()
	contents.Types = append(contents.Types, "Noted")
	for _, format := range []string{"vc+jwt", "vc+sd-jwt"} {
		t.Run(format, func(t *testing.T) {
			f := loaderFormats()[format]
			_, err := f.build(contents, scopedEntries(1023), vc.WithResolver(keys))
			if !errors.Is(err, processor.ErrContextOverflow) || errors.Is(err, vc.ErrNonConformingDocument) {
				t.Fatalf("build over the limit: err = %v, want ErrContextOverflow alone", err)
			}
			cred, err := f.build(contents, scopedEntries(1022), vc.WithResolver(keys))
			if err != nil {
				t.Fatalf("build at the limit: %v", err)
			}
			if err := f.sign(cred, prov, vc.WithResolver(keys)); err != nil {
				t.Fatalf("sign: %v", err)
			}
			token := wireBytes(t, cred)
			for entries, want := range map[int]error{1022: nil, 1023: processor.ErrContextOverflow} {
				parsed, err := vc.ParseCredential(token, scopedEntries(entries))
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				if err := parsed.Verify(vc.WithResolver(keys)); !errors.Is(err, want) {
					t.Errorf("verify with %d entries: err = %v, want %v", entries, err, want)
				}
			}
		})
	}
}

func wireBytes(t *testing.T, c interface{ Serialize() (any, error) }) []byte {
	t.Helper()
	out, err := c.Serialize()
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

// A credential under a context of the issuer's own is built, signed, parsed,
// hashed and verified with a loader, each call asking for the context once. A
// credential keeps the loader it was built or parsed with, and
// WithContextLoader(nil) takes it away for one call.
func TestContextLoader_ServesEveryFormat(t *testing.T) {
	keys, _, p256 := dualCurveDID(t, loaderDID)
	resolver := vc.WithResolver(keys)
	for name, f := range loaderFormats() {
		t.Run(name, func(t *testing.T) {
			l := noteLoader()
			// The build of a JSON credential reads no context, a token's does.
			cred, err := f.build(noteContents(), vc.WithContextLoader(l.load), resolver)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			if n := l.take()[noteURL]; n > 1 {
				t.Errorf("build asked %d times", n)
			}
			if name == "ecdsa-rdfc-2019" {
				l.once(t, "sign", func() error { return f.sign(cred, p256, resolver) })
			} else if err := f.sign(cred, p256, resolver); err != nil {
				t.Fatalf("sign: %v", err)
			}
			l.once(t, "Verify after signing", func() error { return cred.Verify(resolver) })

			raw := wireBytes(t, cred)
			l.take()
			parsed, err := vc.ParseCredential(raw, vc.WithContextLoader(l.load))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if asked := l.take(); len(asked) != 0 {
				t.Errorf("parsing asked for %v", asked)
			}
			l.once(t, "Verify with the kept loader", func() error { return parsed.Verify(resolver) })
			if name == "ecdsa-rdfc-2019" {
				l.once(t, "Hash", func() error { _, err := parsed.Hash(); return err })
				l.once(t, "LegacyHash", func() error { _, err := vc.LegacyHash(parsed); return err })
			} else if _, err := parsed.Hash(); err != nil {
				t.Errorf("Hash: %v", err)
			}
			wantNoLoader(t, "Verify(WithContextLoader(nil))", parsed.Verify(resolver, vc.WithContextLoader(nil)))
			if err := parsed.Verify(resolver); err != nil && errors.Is(err, processor.ErrNoContextLoader) {
				t.Errorf("a loader refused for one call was gone for the next: %v", err)
			}

			// Parsed without a loader, Verify takes one of its own.
			bare, err := vc.ParseCredential(raw)
			if err != nil {
				t.Fatalf("parse without a loader: %v", err)
			}
			wantNoLoader(t, "Verify without a loader", bare.Verify(resolver))
			l.once(t, "Verify with its own loader", func() error { return bare.Verify(resolver, vc.WithContextLoader(l.load)) })
			l.once(t, "ParseCredential with WithVerifyProof", func() error {
				_, err := vc.ParseCredential(raw, vc.WithVerifyProof(), resolver, vc.WithContextLoader(l.load))
				return err
			})
		})
	}
}

// Without a loader every call that needs the context names the URL and the
// option, and none asks the network.
func TestContextLoader_WithoutOneEveryCallNamesTheOption(t *testing.T) {
	keys, _, p256 := dualCurveDID(t, loaderDID)
	resolver := vc.WithResolver(keys)
	for name, f := range loaderFormats() {
		cred, err := f.build(noteContents(), resolver)
		if name == "ecdsa-rdfc-2019" {
			if err != nil {
				t.Fatal(err)
			}
			err = f.sign(cred, p256, resolver)
		}
		wantNoLoader(t, "issue "+name, err)
	}

	l := noteLoader()
	served, err := vc.NewJSONCredential(noteContents(), vc.WithContextLoader(l.load))
	if err != nil {
		t.Fatal(err)
	}
	if err := served.AddProofByProvider(p256, resolver); err != nil {
		t.Fatal(err)
	}
	raw := wireBytes(t, served)
	bare, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, err = bare.Hash()
	wantNoLoader(t, "Hash", err)
	_, err = vc.LegacyHash(bare)
	wantNoLoader(t, "LegacyHash", err)
	_, err = bare.GetSigningInput()
	wantNoLoader(t, "GetSigningInput", err)
	err = bare.Verify(vc.WithResolver(refusingResolver{t}))
	wantNoLoader(t, "Verify", err)
	if !errors.Is(err, vc.ErrUnknownContext) {
		t.Errorf("Verify: err = %v, want ErrUnknownContext too", err)
	}

	// Signing outside the SDK takes the loader in each of its steps.
	proof := &dto.Proof{
		Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019", Created: "2026-01-01T00:00:00Z",
		VerificationMethod: loaderDID + "#key-2", ProofPurpose: "assertionMethod",
	}
	external, err := vc.NewJSONCredential(noteContents())
	if err != nil {
		t.Fatal(err)
	}
	_, err = external.CreateProofSigning(make([]byte, 32), proof)
	wantNoLoader(t, "CreateProofSigning", err)
	priv, extKeys := loaderKey(t)
	external, err = vc.NewJSONCredential(noteContents(), vc.WithContextLoader(l.load))
	if err != nil {
		t.Fatal(err)
	}
	l.take()
	proof = externalNoteProof(t, external, l, priv)
	wantNoLoader(t, "AddCustomProof", external.AddCustomProof(proof, vc.WithVerifyProof(), vc.WithResolver(extKeys), vc.WithContextLoader(nil)))
	l.once(t, "AddCustomProof", func() error {
		return external.AddCustomProof(proof, vc.WithVerifyProof(), vc.WithResolver(extKeys))
	})

	sd, err := vc.NewECDSASDCredential(noteContents())
	if err != nil {
		t.Fatal(err)
	}
	wantNoLoader(t, "ecdsa-sd-2023 sign", sd.AddProofByProvider(p256, []string{"/issuer"}, resolver))
}

// The bytes come from the loader; what the SDK makes of them has not changed.
// The hash is the one release v1.15.1 returns for this credential when its HTTP
// client serves the same context.
func TestContextLoader_KeepsTheHashOfEarlierReleases(t *testing.T) {
	const raw = `{"@context":["https://www.w3.org/ns/credentials/v2","https://contexts.invalid/note/v1"],"id":"urn:uuid:loader","type":["VerifiableCredential"],"issuer":"did:example:loader-issuer","validFrom":"2025-01-01T00:00:00Z","credentialSubject":{"id":"did:example:holder","note":"hello"},"proof":{"type":"DataIntegrityProof","cryptosuite":"ecdsa-rdfc-2019","created":"2025-01-01T00:00:00Z","verificationMethod":"did:example:loader-issuer#key-1","proofPurpose":"assertionMethod","proofValue":"z3FXQjecWufY46yg5abdVZsXqLhxhueuSoZgNSARiKBk9czhSePTFehP8c3PGfb6a22gkfUKods5D2UPjXrw1wJP2"}}`
	cred, err := vc.ParseJSONCredential([]byte(raw), vc.WithContextLoader(noteLoader().load))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := cred.Hash()
	if want := "60e00107dcf4b59522b049dbe242416aa28741fd904beb8df57c035307428f14"; err != nil || hash != want {
		t.Errorf("Hash = %s, %v; want %s", hash, err, want)
	}
}

// v1.15.1 resolved a relative context URL against the document's inline @base.
// The standard form reads it from beside the context that names it; LegacyHash
// returns the hash v1.15.1 returned. Both values are v1.15.1's: the second for
// this document, the first for one whose context names terms.jsonld absolutely.
func TestContextLoader_RelativeContextURL(t *testing.T) {
	const besideContext = "8dfa94e811879001c5bad6e05321ac1f6c59a264cdaf4084109a73b471b8ec21"
	const underBase = "aa6681b7cb2c45391d5042a43d450486a502abc68b87672284cf6a091addfb80"
	l := newLoader(map[string]string{
		"https://rel.invalid/d/ctx":           `{"@context":["terms.jsonld"]}`,
		"https://rel.invalid/d/terms.jsonld":  `{"@context":{"@version":1.1,"note":"https://e.org/FROMCTX"}}`,
		"https://base.invalid/x/terms.jsonld": `{"@context":{"@version":1.1,"note":"https://e.org/FROMBASE"}}`,
	})
	cred, err := vc.ParseJSONCredential([]byte(`{"@context":["https://www.w3.org/ns/credentials/v2",
		{"@base":"https://base.invalid/x/"},"https://rel.invalid/d/ctx"],"type":["VerifiableCredential"],
		"issuer":"did:example:i","validFrom":"2025-01-01T00:00:00Z",
		"credentialSubject":{"id":"did:example:h","note":"x"},
		"proof":{"type":"DataIntegrityProof","cryptosuite":"ecdsa-rdfc-2019","created":"2025-01-01T00:00:00Z",
		"verificationMethod":"did:example:i#key-1","proofPurpose":"assertionMethod",
		"proofValue":"z3FXQjecWufY46yg5abdVZsXqLhxhueuSoZgNSARiKBk9czhSePTFehP8c3PGfb6a22gkfUKods5D2UPjXrw1wJP2"}}`),
		vc.WithContextLoader(l.load))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := cred.Hash(); err != nil || got != besideContext {
		t.Errorf("Hash = %s, %v; want %s", got, err, besideContext)
	}
	l.take()
	if got, err := vc.LegacyHash(cred); err != nil || got != underBase {
		t.Errorf("LegacyHash = %s, %v; want %s", got, err, underBase)
	}
}

// A type-scoped context may name another context by a URL relative to the
// document that defines the type (JSON-LD 1.1 API §4.1.2). What the SDK signs
// under one verifies in every format.
func TestContextLoader_RelativeScopedContextURL(t *testing.T) {
	const dir = "https://contexts.invalid/scoped/"
	priv, resolver := loaderKey(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	for name, scoped := range map[string]string{
		"absolute": dir + "inner",
		"relative": "inner",
	} {
		for format, f := range loaderFormats() {
			t.Run(name+"/"+format, func(t *testing.T) {
				opts := []vc.CredentialOpt{vc.WithResolver(resolver), vc.WithContextLoader(func(_ context.Context, url string) ([]byte, error) {
					switch url {
					case dir + "main":
						return []byte(`{"@context":{"@version":1.1,"Noted":{"@id":"https://example.org/terms#Noted","@context":"` + scoped + `"},"note":"https://example.org/terms#note"}}`), nil
					case dir + "inner":
						return []byte(noteBody), nil
					}
					return nil, fmt.Errorf("asked for %s", url)
				})}
				contents := noteContents()
				contents.Context = []interface{}{contextV2, dir + "main"}
				contents.Types = append(contents.Types, "Noted")
				build, sign := opts, opts
				if format == "ecdsa-rdfc-2019" {
					sign = append(sign[:2:2], vc.WithVerificationMethodKey("key-1"))
				} else {
					build = append(build[:2:2], vc.WithVerificationMethodKey("key-1"))
				}
				cred, err := f.build(contents, build...)
				if err != nil {
					t.Fatalf("build: %v", err)
				}
				if err := f.sign(cred, prov, sign...); err != nil {
					t.Fatalf("sign: %v", err)
				}
				if err := cred.Verify(opts...); err != nil {
					t.Fatalf("verify: %v", err)
				}
			})
		}
	}
}

// ecdsa-sd-2023: the base, its derivation and the derived credential each ask
// once, and the derived credential keeps the loader.
func TestContextLoader_ServesSelectiveDisclosure(t *testing.T) {
	keys, _, p256 := dualCurveDID(t, loaderDID)
	resolver := vc.WithResolver(keys)
	l := noteLoader()
	base, err := vc.NewECDSASDCredential(noteContents(), vc.WithContextLoader(l.load))
	if err != nil {
		t.Fatal(err)
	}
	l.once(t, "sign", func() error { return base.AddProofByProvider(p256, []string{"/issuer"}, resolver) })
	var derived *vc.JSONCredential
	l.once(t, "Derive", func() (err error) {
		derived, err = base.Derive([]string{"/credentialSubject/note"})
		return err
	})
	l.once(t, "Verify", func() error { return derived.Verify(resolver) })

	bare, err := vc.ParseECDSASDCredential(wireBytes(t, base))
	if err != nil {
		t.Fatal(err)
	}
	_, err = bare.Derive([]string{"/credentialSubject/note"})
	wantNoLoader(t, "Derive", err)
}

// Present hands the loader on.
func TestContextLoader_ServesAPresentedSDJWT(t *testing.T) {
	keys, _, p256 := dualCurveDID(t, loaderDID)
	resolver := vc.WithResolver(keys)
	l := noteLoader()
	cred, err := vc.NewJOSECredential(noteContents(), vc.WithContextLoader(l.load), resolver, vc.WithSDSelectivePaths([]string{"credentialSubject.note"}))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(p256, resolver); err != nil {
		t.Fatal(err)
	}
	presented, err := cred.Present(nil)
	if err != nil {
		t.Fatal(err)
	}
	l.once(t, "Verify", func() error { return presented.Verify(resolver) })
}

// The holder controls the @context a Data Integrity proof does not sign as
// text. Contexts the loader answers may stand in any order; one it does not
// answer is refused before a DID is resolved.
func TestContextLoader_ApprovesEachURLAtVerify(t *testing.T) {
	keys, _, p256 := dualCurveDID(t, loaderDID)
	l := noteLoader()
	cred, err := vc.NewJSONCredential(noteContents(), vc.WithContextLoader(l.load))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(p256, vc.WithResolver(keys)); err != nil {
		t.Fatal(err)
	}
	verify := func(contexts []interface{}, resolver vmpkg.ResolverProvider, opts ...vc.CredentialOpt) error {
		var doc map[string]interface{}
		if err := json.Unmarshal(wireBytes(t, cred), &doc); err != nil {
			t.Fatal(err)
		}
		doc["@context"] = contexts
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := vc.ParseJSONCredential(raw, vc.WithContextLoader(l.load))
		if err != nil {
			t.Fatal(err)
		}
		l.take()
		return parsed.Verify(append(opts, vc.WithResolver(resolver))...)
	}
	signed := cred.ExtractField("@context").([]interface{})
	l.docs[otherURL] = `{"@context":{"other":"https://example.org/terms#other"}}`
	if err := verify([]interface{}{contextV2, otherURL, noteURL}, keys); err != nil {
		t.Errorf("another approved context before it: %v", err)
	}
	delete(l.docs, otherURL)
	err = verify(append(signed, otherURL), refusingResolver{t})
	if !errors.Is(err, vc.ErrUnknownContext) || !errors.Is(err, processor.ErrContextLoad) || errors.Is(err, processor.ErrNoContextLoader) || !strings.Contains(err.Error(), otherURL) {
		t.Errorf("a context the loader does not answer: err = %v, want ErrUnknownContext and ErrContextLoad naming it", err)
	}

	// An inline context has no URL to approve: the loader is not asked, and
	// WithKnownContexts approves the whole value.
	inline := append(append([]interface{}{}, signed...), map[string]interface{}{"extra": "https://example.org/terms#extra"})
	if err := verify(inline, refusingResolver{t}); !errors.Is(err, vc.ErrUnknownContext) || !strings.Contains(err.Error(), "WithKnownContexts") {
		t.Errorf("an inline context: err = %v, want ErrUnknownContext that names WithKnownContexts", err)
	}
	if asked := l.take(); len(asked) != 0 {
		t.Errorf("an inline context was refused after asking for %v", asked)
	}
	if err := verify(inline, keys, vc.WithKnownContexts(inline)); err != nil {
		t.Errorf("an approved inline context: %v", err)
	}
}

// WithKnownContexts approves a value and holds no content.
func TestContextLoader_KnownContextsStillNeedsIt(t *testing.T) {
	keys, _, p256 := dualCurveDID(t, loaderDID)
	cred, err := vc.NewJSONCredential(noteContents(), vc.WithContextLoader(noteLoader().load))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(p256, vc.WithResolver(keys)); err != nil {
		t.Fatal(err)
	}
	err = cred.Verify(vc.WithResolver(keys), vc.WithKnownContexts(cred.ExtractField("@context")), vc.WithContextLoader(nil))
	wantNoLoader(t, "Verify", err)
}

// The number of URLs a sender can make one call ask for is bounded, and the
// refusal is not a verdict on the document.
func TestContextLoader_OneCallAsksABoundedNumberOfTimes(t *testing.T) {
	keys, _, p256 := dualCurveDID(t, loaderDID)
	l := noteLoader()
	cred, err := vc.NewJSONCredential(noteContents(), vc.WithContextLoader(l.load))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(p256, vc.WithResolver(keys)); err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(wireBytes(t, cred), &doc); err != nil {
		t.Fatal(err)
	}
	for i := range 2000 {
		url := fmt.Sprintf("https://contexts.invalid/%d", i)
		l.docs[url] = noteBody
		doc["@context"] = append(doc["@context"].([]interface{}), url)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	flooded, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	l.take()
	err = flooded.Verify(vc.WithResolver(refusingResolver{t}), vc.WithContextLoader(l.load))
	if !errors.Is(err, processor.ErrContextOverflow) || errors.Is(err, vc.ErrNonConformingDocument) {
		t.Errorf("err = %v, want ErrContextOverflow", err)
	}
	if n := len(l.take()); n > 1024 {
		t.Errorf("asked for %d URLs, want at most 1024", n)
	}
}

// The loader and the limits are two options of one value; neither resets the
// other, in either order.
func TestContextLoader_StandsBesideTheLimits(t *testing.T) {
	keys, _, p256 := dualCurveDID(t, loaderDID)
	l := noteLoader()
	cred, err := vc.NewJSONCredential(noteContents(), vc.WithContextLoader(l.load))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(p256, vc.WithResolver(keys)); err != nil {
		t.Fatal(err)
	}
	bare, err := vc.ParseJSONCredential(wireBytes(t, cred))
	if err != nil {
		t.Fatal(err)
	}
	load := vc.WithContextLoader(l.load)
	limits := vc.WithJSONLDLimits(processor.JSONLDLimits{MaxValues: 1})
	for name, opts := range map[string][]vc.CredentialOpt{"loader first": {load, limits}, "limits first": {limits, load}} {
		l.take()
		if err := bare.Verify(append(opts, vc.WithResolver(keys))...); !errors.Is(err, processor.ErrTooManyValues) {
			t.Errorf("%s: err = %v, want ErrTooManyValues", name, err)
		}
	}
	generous := vc.WithJSONLDLimits(processor.JSONLDLimits{MaxValues: 1000})
	for name, opts := range map[string][]vc.CredentialOpt{"loader first": {load, generous}, "limits first": {generous, load}} {
		l.once(t, name+", within the limits", func() error { return bare.Verify(append(opts, vc.WithResolver(keys))...) })
	}
}

// One credential may be verified and hashed from several goroutines; each call
// has its own memory of the loader's answers.
func TestContextLoader_ConcurrentCalls(t *testing.T) {
	keys, _, p256 := dualCurveDID(t, loaderDID)
	load := func(context.Context, string) ([]byte, error) { return []byte(noteBody), nil }
	cred, err := vc.NewJSONCredential(noteContents(), vc.WithContextLoader(load))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(p256, vc.WithResolver(keys)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := cred.Verify(vc.WithResolver(keys)); err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
		wg.Go(func() {
			if _, err := cred.Hash(); err != nil {
				t.Errorf("Hash: %v", err)
			}
		})
	}
	wg.Wait()
}

// The context a JwtProof2020 names is read for the data model check, from the
// loader as well.
func TestContextLoader_ServesAJwtProof2020(t *testing.T) {
	doc := map[string]interface{}{
		"@context": []interface{}{contextV2, noteURL}, "type": []interface{}{"VerifiableCredential"}, "issuer": expiryTestDID,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject", "note": "hello"},
	}
	token, keys := signExpiryJWT(t, map[string]interface{}{"iss": expiryTestDID, "vc": doc})
	doc["proof"] = map[string]interface{}{"type": jsonmap.JwtProof2020, "jwt": token}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	wantNoLoader(t, "Verify", cred.Verify(vc.WithResolver(keys)))
	l := noteLoader()
	l.once(t, "Verify", func() error { return cred.Verify(vc.WithResolver(keys), vc.WithContextLoader(l.load)) })
}

// loaderKey returns a P-256 key and a resolver that knows it as key-1 of
// loaderDID.
func loaderKey(t *testing.T) (*ecdsa.PrivateKey, vmpkg.ResolverProvider) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(loaderDID, mustP256VM(t, loaderDID, "key-1", &priv.PublicKey)))
}

// externalNoteProof signs cred outside the SDK, and checks that each step asks
// for the context once.
func externalNoteProof(t *testing.T, cred *vc.JSONCredential, l *recordingLoader, priv *ecdsa.PrivateKey) *dto.Proof {
	t.Helper()
	proof := &dto.Proof{
		Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019", Created: "2026-01-01T00:00:00Z",
		VerificationMethod: loaderDID + "#key-1", ProofPurpose: "assertionMethod",
	}
	var docHash, digest []byte
	l.once(t, "GetSigningInput", func() (err error) { docHash, err = cred.GetSigningInput(); return err })
	l.once(t, "CreateProofSigning", func() (err error) { digest, err = cred.CreateProofSigning(docHash, proof); return err })
	proof.ProofValue = vmpkg.EncodeMultibaseKey(lowSSignature(t, priv, digest))
	return proof
}

// ParseRenderMethods takes plain data, which keeps no loader, so the caller
// passes one.
func TestContextLoader_ServesParseRenderMethods(t *testing.T) {
	l := noteLoader()
	data := vc.CredentialData{
		"@context": []interface{}{contextV2, noteURL, map[string]interface{}{"@vocab": "https://w3id.org/vc/render-method#"}},
		"type":     []interface{}{"VerifiableCredential"}, "issuer": loaderDID,
		"credentialSubject": map[string]interface{}{"id": "did:example:holder", "note": "hello"},
		"renderMethod":      map[string]interface{}{"type": "SuiteRenderMethod", "renderSuite": "html", "template": "data:text/html,%3Cp%3Ehi%3C%2Fp%3E"},
		"proof":             map[string]interface{}{"type": "DataIntegrityProof"},
	}
	_, err := vc.ParseRenderMethods(data)
	wantNoLoader(t, "ParseRenderMethods", err)
	l.once(t, "ParseRenderMethods", func() error { _, err := vc.ParseRenderMethods(data, vc.WithContextLoader(l.load)); return err })
}
