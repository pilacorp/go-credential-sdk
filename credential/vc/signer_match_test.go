package vc_test

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// A JSON credential needs a proof by its issuer (VC Data Integrity 1.0 §2.6);
// proofs of others may stand beside it (§2.1.1).
func TestVerify_JSONCredentialIsSignedByItsIssuer(t *testing.T) {
	const issuer, other = "did:example:match-issuer", "did:example:match-other"
	var docs []*vmpkg.DIDDocument
	providers := map[string]signer.SignerProvider{}
	for _, did := range []string{issuer, other} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		vm, err := vmpkg.NewP256VM(did, "key-1", &key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if providers[did], err = signer.NewP256Provider(key); err != nil {
			t.Fatal(err)
		}
		docs = append(docs, vmpkg.NewDIDDocument(did, vm))
	}
	resolver := vmpkg.NewStaticResolver(docs...)
	waived := vc.WithIssuerMatchNotRequired()

	for _, tc := range []struct {
		name    string
		issuer  interface{}
		member  string // one more member, naming the other DID's victim
		signers []string
		opts    []vc.CredentialOpt
		refused []string // in the error; nil is accepted
		want    error    // nil is ErrSignerNotIssuer
	}{
		{name: "the issuer", issuer: issuer, signers: []string{issuer}},
		{name: "the issuer, an object", issuer: map[string]interface{}{"id": issuer}, signers: []string{issuer}},
		{name: "another DID", issuer: issuer, signers: []string{other}, refused: []string{issuer, other, "WithIssuerMatchNotRequired"}},
		{name: "another DID, an object", issuer: map[string]interface{}{"id": issuer}, signers: []string{other}, refused: []string{issuer, other}},
		{name: "another DID, waived", issuer: issuer, signers: []string{other}, opts: []vc.CredentialOpt{waived}},
		{name: "another DID and the issuer", issuer: issuer, signers: []string{other, issuer}},
		{name: "another DID twice", issuer: issuer, signers: []string{other, other}, refused: []string{"none of the 2 proofs"}},
		{name: "both, the other selected", issuer: issuer, signers: []string{other, issuer},
			opts: []vc.CredentialOpt{vc.WithProofVerificationMethod(other + "#key-1")}, refused: []string{issuer, other}},
		{name: "a second Issuer", issuer: other, member: "Issuer", signers: []string{other}, refused: []string{`"Issuer"`}, want: jose.ErrMalformed},
		{name: "a second Issuer, waived", issuer: other, member: "Issuer", signers: []string{other},
			opts: []vc.CredentialOpt{waived}, refused: []string{`"Issuer"`}, want: jose.ErrMalformed},
		{name: "a second id in issuer", issuer: map[string]interface{}{"id": other, "ID": issuer}, signers: []string{other},
			refused: []string{`"ID"`}, want: jose.ErrMalformed},
		{name: "a second id in issuer, waived", issuer: map[string]interface{}{"id": other, "ID": issuer}, signers: []string{other},
			opts: []vc.CredentialOpt{waived}, refused: []string{`"ID"`}, want: jose.ErrMalformed},
		{name: "a second proof, waived", issuer: issuer, member: "Proof", signers: []string{other},
			opts: []vc.CredentialOpt{waived}, refused: []string{`"Proof"`}, want: jose.ErrMalformed},
		{name: "a Proof and no proof", issuer: issuer, member: "Proof", refused: []string{`"Proof"`}, want: jose.ErrMalformed},
		{name: "an https issuer", issuer: "https://uni.example/issuers/14", signers: []string{other}, refused: []string{"vp.WithVCValidation"}},
		{name: "an https issuer, waived", issuer: "https://uni.example/issuers/14", signers: []string{other}, opts: []vc.CredentialOpt{waived}},
	} {
		doc := jsonmap.JSONMap{
			"@context": []interface{}{contextV2, "https://www.w3.org/ns/credentials/undefined-terms/v2"},
			"type":     []interface{}{"VerifiableCredential"}, "issuer": tc.issuer,
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		}
		if tc.member != "" {
			doc[tc.member] = issuer
		}
		for _, did := range tc.signers {
			if err := doc.AddECDSAProof(providers[did], did+"#key-1", "assertionMethod"); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		check := func(where string, err error) {
			if tc.refused == nil {
				if err != nil {
					t.Errorf("%s, %s: %v", tc.name, where, err)
				}
				return
			}
			want := cmp.Or(tc.want, vc.ErrSignerNotIssuer)
			if !errors.Is(err, want) {
				t.Errorf("%s, %s: err = %v, want %v", tc.name, where, err, want)
				return
			}
			for _, want := range tc.refused {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s, %s: err = %v, want it to name %s", tc.name, where, err, want)
				}
			}
		}
		opts := append([]vc.CredentialOpt{vc.WithResolver(resolver)}, tc.opts...)
		_, err = vc.ParseCredential(raw, append(opts, vc.WithVerifyProof())...)
		check("alone", err)

		// Carried, the credential is held to the same rule by the same option.
		pres := jsonmap.JSONMap{
			"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiablePresentation"},
			"verifiableCredential": []interface{}{map[string]interface{}(doc)},
		}
		carrying, err := json.Marshal(pres)
		if err != nil {
			t.Fatal(err)
		}
		_, err = vp.ParsePresentation(carrying, vp.WithVCValidation(opts...))
		check("carried", err)
	}

	// What Verify refuses is not signed.
	for _, name := range []string{"Issuer", "Proof"} {
		cred, err := vc.ParseJSONCredential([]byte(`{"@context":["` + contextV2 + `","https://www.w3.org/ns/credentials/undefined-terms/v2"],"type":["VerifiableCredential"],
			"issuer":"` + issuer + `","credentialSubject":{"id":"did:example:subject"},"` + name + `":"` + other + `"}`))
		if err != nil {
			t.Fatal(err)
		}
		err = cred.AddProofByProvider(providers[issuer], vc.WithResolver(resolver))
		if !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), `"`+name+`"`) {
			t.Errorf("signing with a second %s: err = %v, want it refused", name, err)
		}
	}
}

// A partner signs for an issuer that lists the partner's public key in its own
// document as its own (Controlled Identifiers 1.0 §2.1.2, §3.3). A reference
// there to the method in the partner's document leaves the partner the signer.
func TestVerify_APartnerSignsForAnIssuer(t *testing.T) {
	const issuer, partner = "did:example:partner-issuer", "did:example:partner"
	keys := map[string]*ecdsa.PrivateKey{}
	methods := map[string]vmpkg.VerificationMethodEntry{}
	for _, did := range []string{issuer, partner} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if methods[did], err = vmpkg.NewP256VM(did, "key-1", &key.PublicKey); err != nil {
			t.Fatal(err)
		}
		keys[did] = key
	}
	listed, err := vmpkg.NewP256VM(issuer, "partner", &keys[partner].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	referencing := vmpkg.NewDIDDocument(issuer, methods[issuer])
	referencing.AssertionMethod = append(referencing.AssertionMethod, partner+"#key-1")
	prov, err := signer.NewP256Provider(keys[partner])
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		document *vmpkg.DIDDocument
		method   string
		want     error
	}{
		{"the key listed as the issuer's", vmpkg.NewDIDDocument(issuer, methods[issuer], listed), issuer + "#partner", nil},
		{"the partner's method referenced", referencing, partner + "#key-1", vc.ErrSignerNotIssuer},
	} {
		doc := jsonmap.JSONMap{"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": issuer,
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"}}
		if err := doc.AddECDSAProof(prov, tc.method, "assertionMethod"); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		resolver := vmpkg.NewStaticResolver(tc.document, vmpkg.NewDIDDocument(partner, methods[partner]))
		if _, err := vc.ParseCredential(raw, vc.WithResolver(resolver), vc.WithVerifyProof()); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

// A caller of WithIssuerMatchNotRequired reads the signers from the proofs, so
// Verify accepts no proof beside a good one that it did not check, except where
// WithProofVerificationMethod selects the good one.
func TestVerify_WithIssuerMatchNotRequiredEveryProofNamesASigner(t *testing.T) {
	const signs, victim = "did:example:every-signer", "did:example:every-victim"
	var docs []*vmpkg.DIDDocument
	var prov signer.SignerProvider
	for _, did := range []string{victim, signs} { // prov ends as the key of signs
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		vm, err := vmpkg.NewP256VM(did, "key-1", &key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, vmpkg.NewDIDDocument(did, vm))
		if prov, err = signer.NewP256Provider(key); err != nil {
			t.Fatal(err)
		}
	}
	doc := jsonmap.JSONMap{"@context": []interface{}{contextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": "https://uni.example/issuers/14",
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"}}
	for _, named := range []string{signs, victim} {
		if err := doc.AddECDSAProof(prov, named+"#key-1", "assertionMethod"); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	opts := []vc.CredentialOpt{vc.WithResolver(vmpkg.NewStaticResolver(docs...)), vc.WithVerifyProof(), vc.WithIssuerMatchNotRequired()}
	if _, err := vc.ParseCredential(raw, opts...); err == nil || !strings.Contains(err.Error(), "invalid proof") {
		t.Errorf("a proof forged for the victim beside a good one: err = %v, want it refused", err)
	}
	if _, err := vc.ParseCredential(raw, append(opts, vc.WithProofVerificationMethod(signs+"#key-1"))...); err != nil {
		t.Errorf("the good one selected: %v", err)
	}
}
