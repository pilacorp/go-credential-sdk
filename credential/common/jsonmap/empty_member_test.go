package jsonmap

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/ecdsasd"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

const emptyMemberDID = "did:example:issuer"

func withContext(url string) JSONMap {
	m := testCredential()
	m["@context"] = append(m["@context"].([]interface{}), url)
	return m
}

// emptyMemberSuites signs a document as another implementation does, with name
// as "" in the proof. The proof configuration it signs is written by hand, in
// N-Quads from the security vocabulary or, for ecdsa-sd-2023, as the JSON the
// suite takes.
func emptyMemberSuites(t *testing.T) map[string]func(name string) (JSONMap, verificationmethod.VerificationMethodEntry) {
	t.Helper()
	p256, pub := p256Signer(t)
	p256VM, err := verificationmethod.NewP256VM(emptyMemberDID, "key-1", pub)
	if err != nil {
		t.Fatal(err)
	}
	k1, k1VM := secp256k1Signer(t, emptyMemberDID)

	proofOf := func(typ, name string) map[string]interface{} {
		return map[string]interface{}{"type": typ, "created": "2024-01-01T00:00:00Z", "verificationMethod": emptyMemberDID + "#key-1", "proofPurpose": "assertionMethod", name: ""}
	}
	hashData := func(m JSONMap, typ, cryptosuite, name string) []byte {
		const sec = "<https://w3id.org/security#"
		quads := []string{
			`<http://purl.org/dc/terms/created> "2024-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime>`,
			`<http://www.w3.org/1999/02/22-rdf-syntax-ns#type> ` + sec + typ + `>`,
		}
		if name == "challenge" {
			quads = append(quads, sec+`challenge> ""`)
		}
		if cryptosuite != "" {
			quads = append(quads, sec+`cryptosuite> "`+cryptosuite+`"^^`+sec+`cryptosuiteString>`)
		}
		if name == "nonce" {
			quads = append(quads, sec+`nonce> ""`)
		}
		quads = append(quads, sec+`proofPurpose> `+sec+`assertionMethod>`, sec+`verificationMethod> <`+emptyMemberDID+`#key-1>`)
		config := sha256.Sum256([]byte("_:c14n0 " + strings.Join(quads, " .\n_:c14n0 ") + " .\n"))
		doc, err := m.DocumentDigest()
		if err != nil {
			t.Fatal(err)
		}
		return append(config[:], doc...)
	}
	sign := func(sp interface{ Sign([]byte) ([]byte, error) }, input []byte) []byte {
		digest := sha256.Sum256(input)
		sig, err := sp.Sign(digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig[:64]
	}
	b64 := base64.RawURLEncoding.EncodeToString
	jws := func(sp interface{ Sign([]byte) ([]byte, error) }, alg string, hashData []byte) string {
		header := b64([]byte(`{"alg":"` + alg + `","b64":false,"crit":["b64"]}`))
		return header + ".." + b64(sign(sp, append([]byte(header+"."), hashData...)))
	}

	return map[string]func(string) (JSONMap, verificationmethod.VerificationMethodEntry){
		"ecdsa-rdfc-2019": func(name string) (JSONMap, verificationmethod.VerificationMethodEntry) {
			m, proof := withContext(dataIntegrityV2Context), proofOf("DataIntegrityProof", name)
			proof["cryptosuite"] = "ecdsa-rdfc-2019"
			proof["proofValue"] = verificationmethod.EncodeMultibaseKey(sign(p256, hashData(m, "DataIntegrityProof", "ecdsa-rdfc-2019", name)))
			m["proof"] = proof
			return m, p256VM
		},
		"EcdsaSecp256k1Signature2019": func(name string) (JSONMap, verificationmethod.VerificationMethodEntry) {
			m, proof := testCredential(), proofOf("EcdsaSecp256k1Signature2019", name)
			proof["jws"] = jws(k1, "ES256K", hashData(m, "EcdsaSecp256k1Signature2019", "", name))
			m["proof"] = proof
			return m, k1VM
		},
		"JsonWebSignature2020": func(name string) (JSONMap, verificationmethod.VerificationMethodEntry) {
			m, proof := withContext(jws2020SuiteContext), proofOf("JsonWebSignature2020", name)
			proof["jws"] = jws(p256, "ES256", hashData(m, "JsonWebSignature2020", "", name))
			m["proof"] = proof
			return m, p256VM
		},
		"ecdsa-sd-2023, derived": func(name string) (JSONMap, verificationmethod.VerificationMethodEntry) {
			m, proof := withContext(dataIntegrityV2Context), proofOf("DataIntegrityProof", name)
			proof["cryptosuite"] = "ecdsa-sd-2023"
			config := map[string]interface{}{"@context": m["@context"]}
			for k, v := range proof {
				config[k] = v
			}
			body, err := m.bodyWithoutProof()
			if err != nil {
				t.Fatal(err)
			}
			if proof["proofValue"], err = ecdsasd.CreateBaseProof(body, config, nil, p256, pub); err != nil {
				t.Fatal(err)
			}
			m["proof"] = proof
			derived, err := m.DeriveECDSASD([]string{"/credentialSubject"})
			if err != nil {
				t.Fatal(err)
			}
			return derived, p256VM
		},
	}
}

// VC DI ECDSA 1.0 §3.2.2 step 2 and §3.5.9 step 1 hash the whole proof without
// proofValue, so a member the signer wrote as "" is signed like any other.
func TestVerifyProof_MemberSignedAsEmpty(t *testing.T) {
	for suite, signed := range emptyMemberSuites(t) {
		for _, name := range []string{"challenge", "nonce"} {
			m, vm := signed(name)
			resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(emptyMemberDID, vm))
			for _, target := range []string{"", vm.ID} {
				if ok, err := m.VerifyProof(resolver, target, WithCheckSignedChallenge()); !ok || err != nil {
					t.Errorf("%s, %s signed as \"\", method %q: ok = %v, err = %v", suite, name, target, ok, err)
				}
			}
			proof := m.getFirstProof().(map[string]interface{})
			proof[name] = "x"
			if ok, _ := m.VerifyProof(resolver, ""); ok {
				t.Errorf("%s: %s changed from \"\" to \"x\" verifies", suite, name)
			}
			delete(proof, name)
			if ok, _ := m.VerifyProof(resolver, ""); ok {
				t.Errorf("%s: %s, signed as \"\", removed: it verifies", suite, name)
			}
		}
	}
}

// A "" that somebody added beside a signature that covers the proof options is
// not signed, so the proof is refused. SDK v1.15.1 and earlier did not see it:
// the option for their documents still accepts them.
func TestVerifyProof_EmptyMemberAddedAfterSigning(t *testing.T) {
	legacy := func(c *proofVerifyConfig) { c.legacyForm = true }
	for name, suite := range everySuite(t, emptyMemberDID) {
		signed := testCredential()
		if err := suite.sign(&signed); err != nil {
			t.Fatal(err)
		}
		resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(emptyMemberDID, suite.vm))
		proof := signed.getFirstProof().(map[string]interface{})
		for _, member := range []string{"challenge", "nonce", "id", "cryptosuite", "proofValue", "jws"} {
			if _, there := proof[member]; there {
				continue
			}
			proof[member] = ""
			if ok, err := signed.VerifyProof(resolver, "", suite.opts...); ok != !suite.signsOptions {
				t.Errorf("%s, %s added as \"\": ok = %v, err = %v", name, member, ok, err)
			}
			if ok, err := signed.VerifyProof(resolver, "", legacy); !ok || err != nil {
				t.Errorf("%s, %s added as \"\", documents of older SDKs accepted: ok = %v, err = %v", name, member, ok, err)
			}
			delete(proof, member)
		}
	}
}

// The older SDKs dropped the "" and never signed or accepted their old form with
// one in it, so the option for their documents does not accept that either.
func TestVerifyProof_OldFormWithAnEmptyMemberIsRefused(t *testing.T) {
	sp, pub := p256Signer(t)
	for name, want := range map[string]bool{"": true, "challenge": false} {
		m := withContext(dataIntegrityV2Context)
		// The old form drops an IRI this long, so the two forms differ.
		m["id"] = "https://a.example/" + strings.Repeat("a", 2083)
		proof := &dto.Proof{Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019, VerificationMethod: emptyMemberDID + "#key-1", ProofPurpose: "assertionMethod"}
		if name != "" {
			proof.Extra = map[string]interface{}{name: ""}
		}
		hashData, err := m.ecdsaHashData(proof, new(digestCache).legacyView())
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(hashData)
		sig, err := sp.Sign(digest[:])
		if err != nil {
			t.Fatal(err)
		}
		proof.ProofValue = verificationmethod.EncodeMultibaseKey(sig[:64])
		m["proof"] = proof.ToMap()
		if ok, err := m.VerifyProof(issuerResolver(t, pub), "", func(c *proofVerifyConfig) { c.legacyForm = true }); ok != want {
			t.Errorf("old form with %q as \"\": ok = %v, err = %v, want %v", name, ok, err, want)
		}
	}
}

// The same for what a holder derives from a base proof with such a member.
func TestDeriveECDSASD_EmptyMemberAddedAfterSigning(t *testing.T) {
	sp, pub := p256Signer(t)
	for _, member := range []string{"challenge", "nonce"} {
		m := withContext(dataIntegrityV2Context)
		if err := m.AddECDSASDBaseProof(sp, emptyMemberDID+"#key-1", "assertionMethod", nil); err != nil {
			t.Fatal(err)
		}
		m.getFirstProof().(map[string]interface{})[member] = ""
		derived, err := m.DeriveECDSASD([]string{"/credentialSubject"})
		if err != nil {
			t.Fatal(err)
		}
		if ok, _ := derived.VerifyProof(issuerResolver(t, pub), ""); ok {
			t.Errorf("%s added as \"\" to the base proof: the derived proof verifies", member)
		}
		if ok, err := derived.VerifyProof(issuerResolver(t, pub), "", func(c *proofVerifyConfig) { c.legacyForm = true }); !ok || err != nil {
			t.Errorf("%s added as \"\" to the base proof, documents of older SDKs accepted: ok = %v, err = %v", member, ok, err)
		}
	}
}

// signedEmptyChallengeBase is a credential with an ecdsa-sd-2023 base proof whose
// issuer signed "challenge": "" beside the given members.
func signedEmptyChallengeBase(t *testing.T, members map[string]interface{}) (JSONMap, *ecdsa.PublicKey) {
	t.Helper()
	sp, pub := p256Signer(t)
	m := withContext(dataIntegrityV2Context)
	proof := map[string]interface{}{"type": "DataIntegrityProof", "cryptosuite": "ecdsa-sd-2023", "created": "2024-01-01T00:00:00Z", "verificationMethod": emptyMemberDID + "#key-1", "proofPurpose": "assertionMethod", "challenge": ""}
	maps.Copy(proof, members)
	config := maps.Clone(proof)
	config["@context"] = m["@context"]
	value, err := ecdsasd.CreateBaseProof(m, config, nil, sp, pub)
	if err != nil {
		t.Fatal(err)
	}
	proof["proofValue"] = value
	m["proof"] = proof
	return m, pub
}

// Verify refuses these members of "" in any proof under this @context, so the
// derived proof leaves them out, and only them: it verifies, with the "" its
// issuer signed, and a document can carry it.
func TestDeriveECDSASD_LeavesOutAnEmptyMemberVerifyRefuses(t *testing.T) {
	for _, added := range [][]string{{"expires"}, {"id"}, {"jws"}, {"expires", "id", "jws"}} {
		m, pub := signedEmptyChallengeBase(t, nil)
		for _, member := range added {
			m["proof"].(map[string]interface{})[member] = ""
		}
		derived, err := m.DeriveECDSASD([]string{"/credentialSubject"})
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := derived.getFirstProof().(map[string]interface{})["challenge"]; !ok || got != "" {
			t.Errorf("%v added: challenge = %v, present %v; want the signed \"\"", added, got, ok)
		}
		if ok, err := derived.VerifyProof(issuerResolver(t, pub), ""); !ok || err != nil {
			t.Errorf("%v added: ok = %v, err = %v", added, ok, err)
		}
		carrier := JSONMap{"@context": derived["@context"], "type": "VerifiablePresentation", "verifiableCredential": map[string]interface{}(derived)}
		if _, err := carrier.DocumentDigest(); err != nil {
			t.Errorf("%v added, derived and carried: %v", added, err)
		}
	}
}

// A limit that the proof does not fit is the caller's to raise: Derive says so
// instead of dropping the signed "".
func TestDeriveECDSASD_LimitOnAProofWithAnEmptyMember(t *testing.T) {
	domains := make([]interface{}, 400)
	for i := range domains {
		domains[i] = fmt.Sprintf("d%d.example", i)
	}
	for _, tc := range []struct {
		limits  processor.JSONLDLimits
		members map[string]interface{}
		want    error
	}{
		{processor.JSONLDLimits{MaxValues: 40}, map[string]interface{}{"domain": domains}, processor.ErrTooManyValues},
		{processor.JSONLDLimits{MaxPathBytes: 2000}, map[string]interface{}{"domain": domains}, processor.ErrPathsTooLong},
		{processor.JSONLDLimits{MaxScopedContextUses: 2}, nil, processor.ErrTooManyScopedContextUses},
	} {
		m, _ := signedEmptyChallengeBase(t, tc.members)
		if _, err := m.DeriveECDSASD([]string{"/credentialSubject"}, processor.JSONLDOptions{JSONLDLimits: tc.limits}); !errors.Is(err, tc.want) {
			t.Errorf("limits %+v: err = %v, want %v", tc.limits, err, tc.want)
		}
	}
}

// Each proof of a set is checked with its own members.
func TestVerifyProof_MemberSignedAsEmptyInASet(t *testing.T) {
	sp, pub := p256Signer(t)
	m := withContext(dataIntegrityV2Context)
	if err := m.AddECDSAProof(sp, emptyMemberDID+"#key-1", "assertionMethod"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"challenge", "nonce"} {
		attachSignedECDSAProof(t, &m, sp, &dto.Proof{Type: DataIntegrityProof, Cryptosuite: ECDSARDFC2019, VerificationMethod: emptyMemberDID + "#key-1",
			ProofPurpose: "assertionMethod", Extra: map[string]interface{}{name: ""}})
	}
	if ok, err := m.VerifyProof(issuerResolver(t, pub), ""); !ok || err != nil {
		t.Errorf("ok = %v, err = %v", ok, err)
	}
}

// A proof read with ParseRawToProof keeps the "" its signer wrote, so it can be
// checked and attached elsewhere.
func TestVerifyDetachedProof_MemberSignedAsEmpty(t *testing.T) {
	m, vm := emptyMemberSuites(t)["ecdsa-rdfc-2019"]("challenge")
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(emptyMemberDID, vm))
	proof, err := ParseRawToProof(m.getFirstProof())
	if err != nil {
		t.Fatal(err)
	}
	delete(m, "proof")
	if err := m.VerifyDetachedProof(resolver, &proof); err != nil {
		t.Error(err)
	}
	unsigned := proof
	unsigned.Nonce, unsigned.Extra = "", map[string]interface{}{"challenge": "", "nonce": ""}
	if err := m.VerifyDetachedProof(resolver, &unsigned); err == nil {
		t.Error("a nonce of \"\" that nobody signed is accepted")
	}
	if err := m.AddCustomProof(&proof); err != nil {
		t.Fatal(err)
	}
	if ok, err := m.VerifyProof(resolver, ""); !ok || err != nil {
		t.Errorf("attached: ok = %v, err = %v", ok, err)
	}
}

// The bytes signed for one proof in each suite, recorded from the SDK before it
// checked empty members.
func TestSignedBytesStayTheSame(t *testing.T) {
	for _, tt := range []struct{ typ, cryptosuite, context, want string }{
		{DataIntegrityProof, ECDSARDFC2019, dataIntegrityV2Context, "05335e202b50f603a3bca8366189fc7e3ebcb3c399425cf809503f469d73b7ad89f11111d0251aede5c50279c90a90ff4ee8766aca4ba7afd5799645fe75fcbd"},
		{DataIntegrityProof, ECDSASD2023, dataIntegrityV2Context, "a5f1a0a7e3c250c84085e0712b247a18573452c88cb20f7b9f7fae4ffe05764089f11111d0251aede5c50279c90a90ff4ee8766aca4ba7afd5799645fe75fcbd"},
		{EcdsaSecp256k1Signature2019, "", credentialsV1Context, "6c81597495e1df8101aedc7b95e3cdbf50c8ea1af990e624e1dfd35a66cdda3689f11111d0251aede5c50279c90a90ff4ee8766aca4ba7afd5799645fe75fcbd"},
		{JsonWebSignature2020, "", jws2020SuiteContext, "a8d93f1d1b546c3debfa43ab6bb88ea075df305e6b986b8e262c1735748a510c89f11111d0251aede5c50279c90a90ff4ee8766aca4ba7afd5799645fe75fcbd"},
	} {
		m := withContext(tt.context)
		got, err := m.ecdsaHashData(&dto.Proof{Type: tt.typ, Cryptosuite: tt.cryptosuite, Created: "2024-01-01T00:00:00Z",
			VerificationMethod: "did:example:issuer#key-1", ProofPurpose: "authentication", Challenge: "c",
			Domain: dto.StringOrStrings{"d1", "d2"}, Nonce: "n"}, new(digestCache))
		if err != nil || hex.EncodeToString(got) != tt.want {
			t.Errorf("%s %s: %x, %v, want %s", tt.typ, tt.cryptosuite, got, err, tt.want)
		}
	}
}
