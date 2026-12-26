package jsonmap

import (
	"testing"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

// What WithChallenge and WithDomain set is in the base proof, under its
// signature, and in every proof derived from it.
func TestAddECDSASDBaseProof_ChallengeAndDomain(t *testing.T) {
	const did, challenge, domain = "did:example:o", "n-1", "rp.example"
	sp, pub := p256Signer(t)
	vm, err := verificationmethod.NewP256VM(did, "key-1", pub)
	if err != nil {
		t.Fatal(err)
	}
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(did, vm))

	m := testCredential()
	if err := m.AddECDSASDBaseProof(sp, did+"#key-1", "assertionMethod", nil,
		WithChallenge(challenge), WithDomain(domain)); err != nil {
		t.Fatal(err)
	}
	derived, err := m.DeriveECDSASD([]string{"/credentialSubject/name"})
	if err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]JSONMap{"base": m, "derived": derived} {
		if p := proofObject(t, doc); p["challenge"] != challenge || p["domain"] != domain {
			t.Errorf("%s proof: challenge %v, domain %v", name, p["challenge"], p["domain"])
		}
	}

	if ok, err := derived.VerifyProof(resolver, did+"#key-1"); err != nil || !ok {
		t.Fatalf("the derived proof does not verify: %v, %v", ok, err)
	}
	for _, member := range []string{"challenge", "domain"} {
		p := proofObject(t, derived)
		signed := p[member]
		p[member] = "other"
		if ok, err := derived.VerifyProof(resolver, did+"#key-1"); err == nil && ok {
			t.Errorf("a derived proof with another %s verified", member)
		}
		p[member] = signed
	}
}
