package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didjwtvc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
)

const (
	v1Context = "https://www.w3.org/2018/credentials/v1"
	v2Context = "https://www.w3.org/ns/credentials/v2"
)

// barePresentation is a presentation with neither holder nor iss, and the
// members of more.
func barePresentation(context string, more map[string]interface{}) map[string]interface{} {
	doc := map[string]interface{}{"@context": []interface{}{context}, "type": []interface{}{"VerifiablePresentation"}}
	maps.Copy(doc, more)
	return doc
}

// signCOSEVP signs a vp+cose. kid goes in the protected header, or, with
// unprotected, in the one the signature does not cover.
func signCOSEVP(t *testing.T, key *ecdsa.PrivateKey, kid string, unprotected bool, claims *cose.CWTClaims, body map[string]interface{}) []byte {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	prot := cose.Protected{Alg: cose.AlgES256, Kid: kid, Typ: "application/vp+cose", Claims: claims}
	if unprotected {
		prot.Kid = ""
	}
	msg, err := cose.Sign1(prot, payload, signP256COSE(key))
	if err != nil {
		t.Fatal(err)
	}
	if !unprotected {
		return msg
	}
	var tag cbor.RawTag
	var parts []cbor.RawMessage
	if err := errors.Join(cbor.Unmarshal(msg, &tag), cbor.Unmarshal(tag.Content, &parts)); err != nil {
		t.Fatal(err)
	}
	if parts[1], err = cbor.Marshal(map[int]interface{}{4: []byte(kid)}); err != nil {
		t.Fatal(err)
	}
	if msg, err = cbor.Marshal(cbor.Tag{Number: 18, Content: parts}); err != nil {
		t.Fatal(err)
	}
	return msg
}

// holder is optional (VCDM 2.0 §4.13). A token with neither holder nor iss is
// signed by the DID of its kid, which must then be a full DID URL;
// WithRequireHolderMatch refuses it, as it does a JSON presentation.
func TestVerify_TokenWithoutHolder(t *testing.T) {
	const did, other = "did:example:no-holder", "did:example:no-holder-other"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)),
		vmpkg.NewDIDDocument(other, mustP256VM(t, other, "key-1", &otherKey.PublicKey)))

	// Each form signs with key, stating iss when it is not empty.
	for name, sign := range map[string]func(kid, iss string) []byte{
		"vp+jwt": func(kid, iss string) []byte {
			return []byte(signJOSEVP(t, prov, kid, barePresentation(v2Context, issClaim(iss))))
		},
		"vp+sd-jwt": func(kid, iss string) []byte {
			return []byte(signVPSDJWT(t, prov, kid, barePresentation(v2Context, issClaim(iss)), nil))
		},
		"vp+cose": func(kid, iss string) []byte {
			var claims *cose.CWTClaims
			if iss != "" {
				claims = &cose.CWTClaims{Iss: iss, HasIss: true}
			}
			return signCOSEVP(t, key, kid, false, claims, barePresentation(v2Context, nil))
		},
		"VC 1.1 JWT": func(kid, iss string) []byte {
			claims := map[string]interface{}{"vp": barePresentation(v1Context, nil)}
			maps.Copy(claims, issClaim(iss))
			return []byte(signJWT11VP(t, prov, kid, claims))
		},
	} {
		t.Run(name, func(t *testing.T) {
			verify := func(raw []byte, opt vp.PresentationOpt) error {
				_, err := vp.ParsePresentation(raw, vp.WithResolver(resolver), opt)
				return err
			}
			if err := verify(sign(did+"#key-1", ""), vp.WithVerifyProof()); err != nil {
				t.Errorf("absolute kid: %v", err)
			}
			if err := verify(sign(did+"#key-1", ""), vp.WithRequireHolderMatch()); !errors.Is(err, vp.ErrSignerNotHolder) {
				t.Errorf("WithRequireHolderMatch: err = %v, want ErrSignerNotHolder", err)
			}
			// iss names the signer, for the option too.
			if err := verify(sign(did+"#key-1", did), vp.WithRequireHolderMatch()); err != nil {
				t.Errorf("iss, WithRequireHolderMatch: %v", err)
			}
			for _, kid := range []string{"#key-1", "key-1", "https://holder.example/keys/1", did} {
				if err := verify(sign(kid, ""), vp.WithVerifyProof()); !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), "full DID URL") {
					t.Errorf("kid %q: err = %v, want a refusal that asks for a full DID URL", kid, err)
				}
			}
			if err := verify(sign(other+"#key-1", ""), vp.WithVerifyProof()); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
				t.Errorf("kid of a DID that did not sign: err = %v, want a bad signature", err)
			}
		})
	}

	// An unprotected kid still finds the key of the holder, but does not say
	// who signed when nothing else does.
	t.Run("vp+cose, unprotected kid", func(t *testing.T) {
		held := barePresentation(v2Context, map[string]interface{}{"holder": did})
		if _, err := vp.ParsePresentation(signCOSEVP(t, key, did+"#key-1", true, nil, held), vp.WithResolver(resolver), vp.WithVerifyProof()); err != nil {
			t.Errorf("with holder: %v", err)
		}
		_, err := vp.ParsePresentation(signCOSEVP(t, key, did+"#key-1", true, nil, barePresentation(v2Context, nil)), vp.WithResolver(resolver), vp.WithVerifyProof())
		if !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), "names no signer") {
			t.Errorf("without holder: err = %v, want no signer", err)
		}
	})
}

func issClaim(iss string) map[string]interface{} {
	if iss == "" {
		return nil
	}
	return map[string]interface{}{"iss": iss}
}

// A JwtProof2020 proof carries a VC 1.1 JWT, so the kid says who signed there
// too. Its verificationMethod does not, since nothing signs it, and a
// presentation whose JWT states a holder beside vp names one: did-jwt-vc shows
// that claim as the holder of the presentation it decodes.
func TestVerify_JwtProof2020WithoutHolder(t *testing.T) {
	const did, named = "did:example:no-holder-jp", "did:example:named-beside-vp"
	k := newConfK1(t, did)
	carried := k.sign(t, map[string]interface{}{"iss": did, "nbf": 1704067200, "vc": map[string]interface{}{
		"@context": []interface{}{v1Context}, "type": []interface{}{"VerifiableCredential"}, "credentialSubject": map[string]interface{}{"id": "did:example:subject"}}})
	beside := func(holder interface{}) map[string]interface{} { return map[string]interface{}{"holder": holder} }
	for _, tc := range []struct {
		name    string
		kid, vm string                 // of the JWT and of the proof
		beside  map[string]interface{} // claims beside vp
		wantErr string                 // "" when it verifies
	}{
		{name: "absolute kid", kid: did + "#key-1"},
		{name: "relative kid", kid: "#key-1", wantErr: "full DID URL"},
		{name: "https kid", kid: "https://holder.example/keys#key-1", wantErr: "full DID URL"},
		{name: "relative kid and verificationMethod", kid: "#key-1", vm: did + "#key-1", wantErr: "full DID URL"},
		{name: "relative verificationMethod", kid: did + "#key-1", vm: "#key-1", wantErr: "proof.verificationMethod \"#key-1\" is relative"},
		{name: "verificationMethod only", vm: did + "#key-1", wantErr: "full DID URL"},
		{name: "holder beside vp", kid: did + "#key-1", beside: beside(named), wantErr: "holder beside vp"},
		{name: "holder object beside vp", kid: did + "#key-1", beside: beside(map[string]interface{}{"id": named}), wantErr: "holder beside vp"},
		{name: "holder array beside vp", kid: did + "#key-1", beside: beside([]interface{}{named}), wantErr: "holder beside vp"},
		{name: "empty holder beside vp", kid: did + "#key-1", beside: beside(""), wantErr: "holder beside vp"},
		{name: "null holder beside vp", kid: did + "#key-1", beside: beside(nil), wantErr: "holder beside vp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]interface{}{"vp": barePresentation(v1Context, map[string]interface{}{"verifiableCredential": []interface{}{carried}})}
			maps.Copy(claims, tc.beside)
			proof := map[string]interface{}{"type": "JwtProof2020", "jwt": k.signKid(t, tc.kid, claims)}
			if tc.vm != "" {
				proof["verificationMethod"] = tc.vm
			}
			decoded, err := didjwtvc.DecodePresentation(claims)
			if err != nil {
				t.Fatal(err)
			}
			decoded.Form["proof"] = proof
			raw, err := json.Marshal(decoded.Form)
			if err != nil {
				t.Fatal(err)
			}
			_, plain := vp.ParsePresentation(raw, vp.WithResolver(k.resolver), vp.WithVerifyProof())
			_, matched := vp.ParsePresentation(raw, vp.WithResolver(k.resolver), vp.WithRequireHolderMatch())
			if tc.wantErr == "" {
				if plain != nil {
					t.Errorf("Verify: %v", plain)
				}
				if !errors.Is(matched, vp.ErrSignerNotHolder) {
					t.Errorf("WithRequireHolderMatch: err = %v, want ErrSignerNotHolder", matched)
				}
				return
			}
			for _, err := range []error{plain, matched} {
				if !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("err = %v, want ErrMalformed with %q", err, tc.wantErr)
				}
			}
		})
	}
}

// A concealed claim may be the holder. RFC 9901 §9.7 has a verifier make sure of
// the claims it deems necessary; this SDK counts holder and iss, so while a
// top-level digest is undisclosed the kid does not stand in for them, nor iss
// for holder under WithRequireHolderMatch.
func TestVPSDJWT_WithheldHolderIsNotAbsent(t *testing.T) {
	const did = "did:example:no-holder-sd"
	resolver, prov := joseVPFixture(t, did)
	digest := sha256.Sum256([]byte(encodeDisclosure(t, []interface{}{"salt", "holder", "did:example:someone-else"})))
	for _, tc := range []struct {
		clear   string // the claim signed in the clear that names the signer
		opt     vp.PresentationOpt
		wantErr string
	}{
		{"", vp.WithVerifyProof(), "lacks holder, iss"},
		{"", vp.WithRequireHolderMatch(), "lacks holder, iss"},
		{"iss", vp.WithVerifyProof(), ""},
		{"iss", vp.WithRequireHolderMatch(), "lacks holder"},
		{"holder", vp.WithRequireHolderMatch(), ""},
	} {
		// Every other claim the proof check reads is signed in the clear.
		payload := barePresentation(v2Context, map[string]interface{}{
			"_sd_alg": "sha-256", "_sd": []interface{}{base64.RawURLEncoding.EncodeToString(digest[:])},
			"aud": testVerifierAudience, "nbf": time.Now().Add(-time.Hour).Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		})
		if tc.clear != "" {
			payload[tc.clear] = did
		}
		_, err := vp.ParsePresentation([]byte(signVPSDJWT(t, prov, did+"#key-1", payload, nil)),
			vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience), tc.opt)
		if (err == nil) != (tc.wantErr == "") || err != nil && !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%q in the clear: err = %v, want %q", tc.clear, err, tc.wantErr)
		}
		// A disclosed holder is refused too, so disclosing is not the only advice.
		if err != nil && !strings.Contains(err.Error(), "sign one that states them in the clear") {
			t.Errorf("%q in the clear: err = %v, want it to say to sign holder in the clear", tc.clear, err)
		}
	}
}

// Without a holder every builder needs the full DID URL of the key, and what it
// signs then verifies.
func TestBuild_WithoutHolder(t *testing.T) {
	const did = "did:example:no-holder-build"
	resolver, prov := joseVPFixture(t, did)
	contents := func(context string) vp.PresentationContents {
		return vp.PresentationContents{Context: []interface{}{context}, Types: []string{"VerifiablePresentation"}}
	}
	signed := func(p interface {
		vp.Presentation
		AddProofByProvider(signer.SignerProvider, ...vp.PresentationOpt) error
	}, err error) (vp.Presentation, error) {
		if err != nil {
			return nil, err
		}
		return p, p.AddProofByProvider(prov)
	}
	for name, build := range map[string]func(key vp.PresentationOpt) (vp.Presentation, error){
		"vp+jwt": func(key vp.PresentationOpt) (vp.Presentation, error) {
			return signed(vp.NewJOSEPresentation(contents(v2Context), vp.WithResolver(resolver), key))
		},
		"vp+sd-jwt": func(key vp.PresentationOpt) (vp.Presentation, error) {
			c := contents(v2Context)
			c.Context = append(c.Context, "https://www.w3.org/ns/credentials/undefined-terms/v2")
			c.CustomFields = map[string]interface{}{"termsOfAgreement": map[string]interface{}{"type": "ConsentReceipt", "consentedTo": "v"}}
			return signed(vp.NewJOSEPresentation(c, vp.WithResolver(resolver), key, vp.WithSDSelectivePaths([]string{"termsOfAgreement.consentedTo"})))
		},
		"vp+cose": func(key vp.PresentationOpt) (vp.Presentation, error) {
			return signed(vp.NewCOSEPresentation(contents(v2Context), vp.WithResolver(resolver), key))
		},
		"VC 1.1 JWT": func(key vp.PresentationOpt) (vp.Presentation, error) {
			return signed(vp.NewJWTPresentation(contents(v1Context), vp.WithResolver(resolver), key))
		},
		"JSON-LD": func(key vp.PresentationOpt) (vp.Presentation, error) {
			p, err := vp.NewJSONPresentation(contents(v2Context))
			if err != nil {
				return nil, err
			}
			return p, p.AddProofByProvider(prov, vp.WithResolver(resolver), key)
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, key := range []string{"", "key-1", "#key-1", did} {
				if _, err := build(vp.WithVerificationMethodKey(key)); err == nil || !strings.Contains(err.Error(), "holder is missing") || !strings.Contains(err.Error(), "a JSON presentation takes a DID URL only") {
					t.Errorf("key %q: err = %v, want it to say holder is missing", key, err)
				}
			}
			p, err := build(vp.WithVerificationMethodKey(did + "#key-1"))
			if err != nil {
				t.Fatalf("full DID URL: %v", err)
			}
			if err := p.Verify(vp.WithResolver(resolver)); err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
	}
}

// A holder that is there but names nobody is not an absent one: the full DID
// URL of a key does not let such a presentation be signed.
func TestAddProof_UnreadableHolder(t *testing.T) {
	const did = "did:example:no-holder-unreadable"
	resolver, prov := joseVPFixture(t, did)
	for name, holder := range map[string]interface{}{"null": nil, "array": []interface{}{did}} {
		raw, err := json.Marshal(barePresentation(v1Context, map[string]interface{}{"holder": holder}))
		if err != nil {
			t.Fatal(err)
		}
		p, err := vp.ParseJSONPresentation(raw)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		if err := p.AddProofByProvider(prov, vp.WithResolver(resolver), vp.WithVerificationMethodKey(did+"#key-1")); err == nil || !strings.Contains(err.Error(), "holder is invalid") {
			t.Errorf("%s: err = %v, want it to say holder is invalid", name, err)
		}
	}
}
