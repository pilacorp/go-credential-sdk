package vp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// Every token format verifies with a key the holder's document lists for
// authentication, whatever the scheme of its URL and whichever document defines
// it (CID 1.0 §2.3, §3.3; VC-JOSE-COSE §4.2), and with no other key. Every rule is
// in signerkey's TestVerify_KeyTheSignerLists.
func TestVerify_TokenOfAKeyTheHolderLists(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	body := func(holder string) map[string]interface{} {
		if holder == "" {
			return nil
		}
		return map[string]interface{}{"holder": holder}
	}
	formats := map[string]func(holder, kid string) []byte{
		"vp+jwt": func(holder, kid string) []byte {
			return []byte(signJOSEVP(t, prov, kid, barePresentation(v2Context, body(holder))))
		},
		"vp+sd-jwt": func(holder, kid string) []byte {
			return []byte(signVPSDJWT(t, prov, kid, barePresentation(v2Context, body(holder)), nil))
		},
		"vp+cose": func(holder, kid string) []byte {
			var claims *cose.CWTClaims
			return signCOSEVP(t, key, kid, false, claims, barePresentation(v2Context, body(holder)))
		},
		"VP 1.1 JWT": func(holder, kid string) []byte {
			claims := map[string]interface{}{"vp": barePresentation(v1Context, body(holder))}
			if holder != "" {
				maps.Copy(claims, issClaim(holder))
			}
			return []byte(signJWT11VP(t, prov, kid, claims))
		},
	}
	const web, did, other = "https://holder.example/1", "did:example:lists", "did:example:defines"
	method := func(id, controller string) vmpkg.VerificationMethodEntry {
		vm := mustP256VM(t, "did:example:x", "x", &key.PublicKey)
		vm.ID, vm.Controller, vm.Type = id, controller, "JsonWebKey"
		return vm
	}
	for _, tc := range []struct {
		name, holder, kid string
		lists             []string // by the holder
		ok                bool
	}{
		{"https holder", web, web + "#key-1", []string{web + "#key-1"}, true},
		{"https holder, kid without a fragment", web, web + "/keys/1", []string{web + "/keys/1"}, true},
		{"key of another DID, listed", did, other + "#key-1", []string{other + "#key-1"}, true},
		{"key of another DID, not listed", did, other + "#key-1", nil, false},
		{"no holder, https kid", "", web + "#key-1", []string{web + "#key-1"}, true},
		{"no holder, kid without a fragment", "", web + "/keys/1", []string{web + "/keys/1"}, false},
	} {
		holder := tc.holder
		if holder == "" {
			holder = web
		}
		resolver := vmpkg.NewStaticResolver(
			&vmpkg.DIDDocument{ID: holder, VerificationMethod: []vmpkg.VerificationMethodEntry{method(web+"#key-1", web), method(web+"/keys/1", web)}, Authentication: tc.lists},
			vmpkg.NewDIDDocument(other, method(other+"#key-1", other)))
		for format, sign := range formats {
			_, err := vp.ParsePresentation(sign(tc.holder, tc.kid), vp.WithResolver(resolver), vp.WithVerifyProof())
			if (err == nil) != tc.ok {
				t.Errorf("%s, %s: err = %v, want ok %v", format, tc.name, err, tc.ok)
			}
		}
	}

	// The builder signs what verifies; without a holder, for a key given in full.
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(web, method(web+"#key-1", web)))
	for _, holder := range []string{web, ""} {
		p, err := vp.NewJOSEPresentation(joseVPContents(holder), vp.WithResolver(resolver), vp.WithVerificationMethodKey(web+"#key-1"))
		if err == nil {
			err = p.AddProofByProvider(prov)
		}
		if err == nil {
			err = p.Verify(vp.WithResolver(resolver))
		}
		if err != nil {
			t.Errorf("holder %q: %v", holder, err)
		}
		j, err := vp.NewJSONPresentation(joseVPContents(holder))
		if err != nil {
			t.Fatal(err)
		}
		if err := j.AddProofByProvider(prov, vp.WithResolver(resolver), vp.WithVerificationMethodKey(web+"#key-1")); err == nil {
			t.Errorf("JSON presentation of holder %q signed with an https key, which does not verify", holder)
		}
	}

	// A method without a fragment signs the presentation of a named holder, and no
	// JSON one, on which it would not verify.
	for _, holder := range []string{did, web} {
		id := holder + "/keys/1"
		resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holder, method(id, holder)))
		p, err := vp.NewJOSEPresentation(joseVPContents(holder), vp.WithResolver(resolver), vp.WithVerificationMethodKey(id))
		if err == nil {
			err = p.AddProofByProvider(prov)
		}
		if err == nil {
			err = p.Verify(vp.WithResolver(resolver))
		}
		if err != nil {
			t.Errorf("holder %s, key %s: %v", holder, id, err)
		}
		j, err := vp.NewJSONPresentation(joseVPContents(holder))
		if err != nil {
			t.Fatal(err)
		}
		if err := j.AddProofByProvider(prov, vp.WithResolver(resolver)); !errors.Is(err, vmpkg.ErrMethodNotFound) {
			t.Errorf("JSON presentation of %s with key %s: err = %v, want ErrMethodNotFound", holder, id, err)
		}
	}
}

func TestBuild_PinnedURN(t *testing.T) {
	const pin = "urn:example:key:1"
	provider := mustP256Signer(t)
	fragment := mustP256VM(t, testDID, "default", provider.Public())
	fragment.Type = "JsonWebKey"
	// Both IDs use the same key, so verification alone cannot detect an ignored pin.
	urn := fragment
	urn.ID = pin
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(testDID, fragment, urn))

	t.Run("vp+jwt", func(t *testing.T) {
		p, err := vp.NewJOSEPresentation(joseVPContents(testDID), vp.WithResolver(resolver), vp.WithVerificationMethodKey(pin))
		if err != nil {
			t.Fatal(err)
		}
		if err := p.AddProofByProvider(provider); err != nil {
			t.Fatal(err)
		}
		checkTokenKID(t, p, pin)
		if err := p.Verify(vp.WithResolver(resolver)); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("vc+jwt", func(t *testing.T) {
		contents := vc.CredentialContents{
			Context: []interface{}{v2Context},
			Types:   []string{"VerifiableCredential"},
			Issuer:  testDID,
			Subject: []vc.Subject{{ID: "did:example:subject"}},
		}
		c, err := vc.NewJOSECredential(contents, vc.WithResolver(resolver), vc.WithVerificationMethodKey(pin))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddProofByProvider(provider); err != nil {
			t.Fatal(err)
		}
		checkTokenKID(t, c, pin)
		if err := c.Verify(vc.WithResolver(resolver)); err != nil {
			t.Fatal(err)
		}
	})
}

func checkTokenKID(t *testing.T, token interface{ Serialize() (any, error) }, want string) {
	t.Helper()
	raw, err := token.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	compact, ok := raw.(string)
	if !ok {
		t.Fatalf("serialized token is %T", raw)
	}
	header, err := jws.UnverifiedHeader(compact)
	if err != nil {
		t.Fatal(err)
	}
	if got := header.Kid(); got != want {
		t.Errorf("kid = %q, want %q", got, want)
	}
}

// The two methods use distinct keys on the same curve. An algorithm check
// alone cannot tell whether the signer's key matches the selected kid.
func TestBuild_MixedKeys(t *testing.T) {
	legacy := mustP256Signer(t)
	fragment, err := vmpkg.NewP256MultikeyVM(testDID, "key-1", legacy.Public())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	current, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	jwk := mustP256VM(t, testDID, "key-2", current.Public())
	jwk.ID, jwk.Type = testDID+"/keys/2", "JsonWebKey"
	resolver := vp.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(testDID, fragment, jwk)))
	contents := joseVPContents(testDID)
	check := func(p vp.Presentation, want string) {
		t.Helper()
		if err := p.Verify(resolver); err != nil {
			t.Fatal(err)
		}
		checkTokenKID(t, p, want)
	}
	p, err := vp.NewJOSEPresentation(contents, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AddProofByProvider(legacy); !errors.Is(err, jws.ErrBadSignature) {
		t.Fatalf("unpinned old signer: %v, want ErrBadSignature", err)
	}
	if err := p.AddProofByProvider(current); err != nil {
		t.Fatal(err)
	}
	check(p, jwk.ID)
	pinned, err := vp.NewJOSEPresentation(contents, resolver, vp.WithVerificationMethodKey("#key-1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pinned.AddProofByProvider(legacy); err != nil {
		t.Fatal(err)
	}
	check(pinned, fragment.ID)
	jwt, err := vp.NewJWTPresentation(vp11(contents), resolver)
	if err != nil {
		t.Fatal(err)
	}
	if err := jwt.AddProofByProvider(legacy); err != nil {
		t.Fatal(err)
	}
	check(jwt, fragment.ID)
}

func TestVerify_SDJWTKeyType(t *testing.T) {
	const web = "https://holder.example/1"
	prov := mustP256Signer(t)
	m := mustP256VM(t, web, "key-1", prov.Public())
	raw := []byte(signVPSDJWT(t, prov, m.ID, barePresentation(v2Context, map[string]any{"holder": web}), nil))
	resolve := func() vp.PresentationOpt {
		return vp.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(web, m)))
	}
	m.Type = "JsonWebKey"
	if _, err := vp.ParsePresentation(raw, resolve(), vp.WithVerifyProof()); err != nil {
		t.Fatal(err)
	}
	m.Type = "JsonWebKey2020"
	if _, err := vp.ParsePresentation(raw, resolve(), vp.WithVerifyProof()); !errors.Is(err, vmpkg.ErrMethodNotFound) {
		t.Fatalf("changed key type: %v, want ErrMethodNotFound", err)
	}
	// Signing checks revocation before type. Verification checks type first.
	past := time.Now().Add(-time.Hour)
	m.Revoked = &past
	if _, err := vp.NewJOSEPresentation(joseVPContents(web), resolve(), vp.WithVerificationMethodKey(m.ID)); !errors.Is(err, vmpkg.ErrKeyRevoked) {
		t.Errorf("signing: %v, want ErrKeyRevoked", err)
	}
	if _, err := vp.ParsePresentation(raw, resolve(), vp.WithVerifyProof()); !errors.Is(err, vmpkg.ErrMethodNotFound) {
		t.Errorf("verification: %v, want ErrMethodNotFound", err)
	}
}

// As vc's TestBuild_TypeOfTheKey, with and without a holder. A proof on a JSON
// presentation is held to no type: another party may sign one with any.
func TestBuild_TypeOfTheKey(t *testing.T) {
	const did, web, other = "did:example:holder", "https://holder.example/1", "did:example:other"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	type token interface {
		vp.Presentation
		AddProofByProvider(signer.SignerProvider, ...vp.PresentationOpt) error
	}
	builders := map[string]func(holder string, opts ...vp.PresentationOpt) (token, error){
		"vp+jwt": func(holder string, opts ...vp.PresentationOpt) (token, error) {
			return vp.NewJOSEPresentation(joseVPContents(holder), opts...)
		},
		"vp+cose": func(holder string, opts ...vp.PresentationOpt) (token, error) {
			return vp.NewCOSEPresentation(joseVPContents(holder), opts...)
		},
		"VP 1.1 JWT": func(holder string, opts ...vp.PresentationOpt) (token, error) {
			return vp.NewJWTPresentation(vp.PresentationContents{Context: []interface{}{v1Context}, Types: []string{"VerifiablePresentation"}, Holder: holder}, opts...)
		},
	}
	for _, tc := range []struct {
		name, holder, owner, id string
		anyType                 bool
	}{
		{"own key of a DID", did, did, did + "#key-1", true},
		{"own key of a DID, no fragment", did, did, did + "/keys/1", false},
		{"own key of an https holder", web, web, web + "#key-1", false},
		{"key of another DID", did, other, other + "#key-1", false},
		{"no holder, key of a DID", "", did, did + "#key-1", true},
		{"no holder, key of an https document", "", web, web + "#key-1", false},
	} {
		resolverOf := func(typ string) vp.PresentationOpt {
			vm := mustP256VM(t, "did:example:x", "x", &key.PublicKey)
			vm.ID, vm.Controller, vm.Type = tc.id, tc.owner, typ
			docs := []*vmpkg.DIDDocument{vmpkg.NewDIDDocument(tc.owner, vm)}
			if tc.holder != "" && tc.holder != tc.owner {
				docs = append(docs, &vmpkg.DIDDocument{ID: tc.holder, Authentication: []string{tc.id}})
			}
			return vp.WithResolver(vmpkg.NewStaticResolver(docs...))
		}
		for _, typ := range []string{"JsonWebKey", "JsonWebKey2020"} {
			resolver := resolverOf(typ)
			for format, build := range builders {
				p, err := build(tc.holder, resolver, vp.WithVerificationMethodKey(tc.id))
				anyType := tc.anyType || format == "VP 1.1 JWT"
				if typ != "JsonWebKey" && !anyType {
					if !errors.Is(err, vmpkg.ErrMethodNotFound) {
						t.Errorf("%s, %s, %s: err = %v, want ErrMethodNotFound", format, tc.name, typ, err)
					}
					continue
				}
				if err == nil {
					err = p.AddProofByProvider(prov)
				}
				if err == nil {
					err = p.Verify(resolver)
				}
				if err != nil {
					t.Errorf("%s, %s, %s: %v", format, tc.name, typ, err)
					continue
				}
				if err := p.Verify(resolverOf("JsonWebKey2020")); anyType && err != nil || !anyType && !errors.Is(err, vmpkg.ErrMethodNotFound) {
					t.Errorf("%s, %s, the type changed after the build: err = %v, want it to verify: %v", format, tc.name, err, anyType)
				}
			}
			if tc.owner == other {
				j, err := vp.NewJSONPresentation(joseVPContents(tc.holder))
				if err == nil {
					err = j.AddProofByProvider(prov, resolver, vp.WithVerificationMethodKey(tc.id))
				}
				if err != nil {
					t.Errorf("JSON, %s, %s: %v", tc.name, typ, err)
				}
			}
		}
	}
}

// As vc's TestAddProof_JSONPinIsCheckedBeforeALookup, with and without a holder.
func TestAddProof_JSONPinIsCheckedBeforeALookup(t *testing.T) {
	const did = "did:example:holder"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, holder := range []string{did, ""} {
		for _, pin := range []string{did + "/keys/1", did, "https://b.example/7#key-1", "https://b.example/7/keys/1"} {
			p, err := vp.NewJSONPresentation(vp.PresentationContents{Context: []interface{}{v2Context}, Types: []string{"VerifiablePresentation"}, Holder: holder})
			if err != nil {
				t.Fatal(err)
			}
			r := &askedResolver{ResolverProvider: vmpkg.NewStaticResolver()}
			if err := p.AddProofByProvider(prov, vp.WithResolver(r), vp.WithVerificationMethodKey(pin)); err == nil || errors.Is(err, vmpkg.ErrDIDNotFound) || r.asked != 0 {
				t.Errorf("holder %q, pin %s: err = %v after %d lookups, want a refusal of the pin before any", holder, pin, err, r.asked)
			}
		}
	}
}

type askedResolver struct {
	vmpkg.ResolverProvider
	asked int
}

func (r *askedResolver) ResolveDocument(ctx context.Context, did string) (*vmpkg.DIDDocument, error) {
	r.asked++
	return r.ResolverProvider.ResolveDocument(ctx, did)
}
