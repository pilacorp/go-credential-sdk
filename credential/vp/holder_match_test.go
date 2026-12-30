package vp_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didjwtvc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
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

}

// A JwtProof2020 proof is by the iss of the JWT in jwt. A claim or a member of
// the proof in other letters is another one, and names nobody.
func TestVerify_JwtProof2020ReadsItsSignerByExactNames(t *testing.T) {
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
	for _, tc := range []struct{ in, name, refused string }{{"", "", ""}, {"body", "Holder", ""}, {"body", "Iss", ""}, {"body", "VP", ""},
		{"proof", "Jwt", ""}, {"proof", "VerificationMethod", ""}, {"proof, alone", "Jwt", "missing jwt"}} {
		vpClaim := map[string]interface{}{"@context": append(v1, "https://w3id.org/security/data-integrity/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"), "type": []interface{}{"VerifiablePresentation"}, "verifiableCredential": []interface{}{carried}}
		claims := map[string]interface{}{"iss": k.did, "vp": vpClaim}
		if tc.in == "body" {
			claims[tc.name] = "did:example:other"
		}
		// did-jwt-vc copies the claims beside vp into the presentation.
		decoded, err := didjwtvc.DecodePresentation(claims)
		if err != nil {
			t.Fatal(err)
		}
		doc := decoded.Form
		proof := map[string]interface{}{"type": "JwtProof2020", "jwt": k.sign(t, claims)}
		switch tc.in {
		case "proof":
			proof[tc.name] = "e30.e30.e30"
		case "proof, alone":
			proof[tc.name] = proof["jwt"]
			delete(proof, "jwt")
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
		if tc.refused == "" && err != nil {
			t.Errorf("%s in the %s: %v", tc.name, tc.in, err)
		}
		if tc.refused != "" && (err == nil || !strings.Contains(err.Error(), tc.refused)) {
			t.Errorf("%s in the %s: err = %v, want %q", tc.name, tc.in, err, tc.refused)
		}
	}
}

// What is signed is what is verified: a term in other letters is signed where a
// context defines it, and refused where none does (VC Data Integrity §2.4.3).
func TestAddProof_ANameInOtherLettersIsATermLikeAnyOther(t *testing.T) {
	const did, v2, undefinedTerms = "did:example:match-signing", `"https://www.w3.org/ns/credentials/v2"`, `"https://www.w3.org/ns/credentials/undefined-terms/v2"`
	resolver, prov := joseVPFixture(t, did)
	for _, members := range []string{
		`"holder":"` + did + `","Holder":"did:example:other"`,
		`"holder":"` + did + `","Proof":"did:example:other"`,
		`"holder":{"id":"` + did + `","ID":"did:example:other"}`,
	} {
		for context, defined := range map[string]bool{v2 + "," + undefinedTerms: true, v2: false} {
			pres, err := vp.ParseJSONPresentation([]byte(`{"@context":[` + context + `],"type":["VerifiablePresentation"],` + members + `}`))
			if err != nil {
				t.Fatal(err)
			}
			err = pres.AddProofByProvider(prov, vp.WithResolver(resolver))
			if defined && err == nil {
				err = pres.Verify(vp.WithResolver(resolver), vp.WithRequireHolderMatch())
			}
			if defined != (err == nil) {
				t.Errorf("%s under %s: err = %v", members, context, err)
			}
		}
	}
}
