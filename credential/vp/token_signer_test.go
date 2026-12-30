package vp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"maps"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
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
		"VC 1.1 JWT": func(holder, kid string) []byte {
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
