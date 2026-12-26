package vp_test

import (
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didjwtvc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// WithRequireHolderMatch holds a proof of a JSON presentation to its holder;
// without it the two are not compared (VC Data Integrity 1.0 §2.6).
func TestVerify_WithRequireHolderMatch(t *testing.T) {
	const signs = "did:example:match-signer"
	resolver, prov := joseVPFixture(t, signs)
	for _, tc := range []struct {
		name   string
		holder interface{} // nil leaves it out
		want   []string    // in the refusal under the option; nil is accepted
	}{
		{"the holder", signs, nil},
		{"the holder, an object", map[string]interface{}{"id": signs}, nil},
		{"another DID", "did:example:match-holder", []string{signs, "did:example:match-holder"}},
		{"no holder", nil, []string{"no holder", signs}},
	} {
		doc := jsonmap.JSONMap{"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"}, "type": []interface{}{"VerifiablePresentation"}}
		if tc.holder != nil {
			doc["holder"] = tc.holder
		}
		if err := doc.AddECDSAProof(prov, signs+"#key-1", "authentication"); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vp.ParsePresentation(raw, vp.WithResolver(resolver), vp.WithVerifyProof()); err != nil {
			t.Errorf("%s, no option: %v", tc.name, err)
		}
		_, err = vp.ParsePresentation(raw, vp.WithResolver(resolver), vp.WithRequireHolderMatch())
		if tc.want == nil {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if !errors.Is(err, vp.ErrSignerNotHolder) {
			t.Errorf("%s: err = %v, want ErrSignerNotHolder", tc.name, err)
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: err = %v, want it to name %s", tc.name, err, want)
			}
		}
	}

	// Only the selected proof is verified, so only it can match the holder.
	const other = "did:example:match-other"
	doc := jsonmap.JSONMap{"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"}, "type": []interface{}{"VerifiablePresentation"}, "holder": other}
	for _, did := range []string{signs, other} {
		if err := doc.AddECDSAProof(prov, did+"#key-1", "authentication"); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	_, err = vp.ParsePresentation(raw, vp.WithResolver(resolver), vp.WithProofVerificationMethod(signs+"#key-1"), vp.WithRequireHolderMatch())
	if !errors.Is(err, vp.ErrSignerNotHolder) {
		t.Errorf("another proof names the holder: err = %v, want ErrSignerNotHolder", err)
	}

	// A reader that ignores case could take "Holder" or "ID" for what is compared.
	for variant, members := range map[string]map[string]interface{}{
		"Holder": {"holder": signs, "Holder": other},
		"ID":     {"holder": map[string]interface{}{"id": signs, "ID": other}},
	} {
		doc = jsonmap.JSONMap{"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"},
			"type": []interface{}{"VerifiablePresentation"}}
		maps.Copy(doc, members)
		if err := doc.AddECDSAProof(prov, signs+"#key-1", "authentication"); err != nil {
			t.Fatal(err)
		}
		if raw, err = json.Marshal(doc); err != nil {
			t.Fatal(err)
		}
		// The caller may compare it when the option does not.
		for asked, opt := range map[string]vp.PresentationOpt{"asked for": vp.WithRequireHolderMatch(), "not asked for": vp.WithVerifyProof()} {
			_, err = vp.ParsePresentation(raw, vp.WithResolver(resolver), opt)
			if !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), `"`+variant+`"`) {
				t.Errorf("a second %s, the holder %s: err = %v, want it refused", variant, asked, err)
			}
		}
	}
}

// The proof of a JwtProof2020 presentation is by its holder without any option,
// so a second holder, which the signer can put in the JWT, or a second jwt, which
// anyone can write beside the first, is refused without one too.
func TestVerify_JwtProof2020RefusesASecondNameForItsSigner(t *testing.T) {
	k := newConfK1(t, "did:example:match-jwtproof")
	v1 := []interface{}{"https://www.w3.org/2018/credentials/v1"}
	carried := k.sign(t, map[string]interface{}{"iss": k.did, "nbf": 1704067200, "vc": map[string]interface{}{
		"@context": v1, "type": []interface{}{"VerifiableCredential"}, "credentialSubject": map[string]interface{}{"id": "did:example:subject"}}})
	const cosigner = "did:example:match-cosigner"
	cosigners, prov := joseVPFixture(t, cosigner)
	var docs []*verificationmethod.DIDDocument
	for did, from := range map[string]verificationmethod.ResolverProvider{k.did: k.resolver, cosigner: cosigners} {
		d, err := from.ResolveDocument(t.Context(), did)
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, d)
	}
	resolver := verificationmethod.NewStaticResolver(docs...)
	for _, tc := range []struct{ in, variant string }{{"", ""}, {"body", "Holder"}, {"body", "Iss"}, {"body", "VP"}, {"proof", "Jwt"}} {
		vpClaim := map[string]interface{}{"@context": append(v1, "https://w3id.org/security/data-integrity/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"), "type": []interface{}{"VerifiablePresentation"}, "verifiableCredential": []interface{}{carried}}
		claims := map[string]interface{}{"iss": k.did, "vp": vpClaim}
		if tc.in == "body" {
			claims[tc.variant] = "did:example:victim"
		}
		// did-jwt-vc copies the claims beside vp into the presentation.
		decoded, err := didjwtvc.DecodePresentation(claims)
		if err != nil {
			t.Fatal(err)
		}
		doc := decoded.Form
		proof := map[string]interface{}{"type": "JwtProof2020", "jwt": k.sign(t, claims)}
		if tc.in == "proof" {
			proof[tc.variant] = "e30.e30.e30"
		}
		// Another proof stands first: which kind each one is decides, not the first.
		signed := jsonmap.JSONMap(doc)
		if err := signed.AddECDSAProof(prov, cosigner+"#key-1", "authentication"); err != nil {
			t.Fatal(err)
		}
		doc["proof"] = []interface{}{doc["proof"], proof}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		_, err = vp.ParsePresentation(raw, vp.WithResolver(resolver), vp.WithVerifyProof())
		if tc.variant == "" {
			if err != nil {
				t.Fatal(err)
			}
			continue
		}
		if !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), `"`+tc.variant+`"`) {
			t.Errorf("a second %s: err = %v, want it refused", tc.variant, err)
		}
	}
}

// What Verify can refuse for the name of the signer is not signed.
func TestAddProof_RefusesASecondNameForItsSigner(t *testing.T) {
	const did = "did:example:match-signing"
	resolver, prov := joseVPFixture(t, did)
	for name, holder := range map[string]string{
		"Holder": `"holder":"` + did + `","Holder":"did:example:victim"`,
		"Proof":  `"holder":"` + did + `","Proof":"did:example:victim"`,
		"ID":     `"holder":{"id":"` + did + `","ID":"did:example:victim"}`,
	} {
		pres, err := vp.ParseJSONPresentation([]byte(`{"@context":["https://www.w3.org/ns/credentials/v2","https://www.w3.org/ns/credentials/undefined-terms/v2"],
			"type":["VerifiablePresentation"],` + holder + `}`))
		if err != nil {
			t.Fatal(err)
		}
		err = pres.AddProofByProvider(prov, vp.WithResolver(resolver))
		if !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), `"`+name+`"`) {
			t.Errorf("a second %s: err = %v, want it refused", name, err)
		}
	}
}
