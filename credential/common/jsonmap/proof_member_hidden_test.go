package jsonmap

import (
	"encoding/hex"
	"errors"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

// The signature of these suites covers the RDF of the proof configuration, and
// the SDK reads the members of the proof by name. A holder can keep the RDF and
// move a member out of the reader's sight, so every suite refuses a proof whose
// members do not say what it signs.
func TestVerifyProof_RefusesAProofMemberWrittenUnderAnotherName(t *testing.T) {
	const did = "did:example:hidden"
	p256, pub := p256Signer(t)
	p256VM, err := verificationmethod.NewP256VM(did, "key-1", pub)
	if err != nil {
		t.Fatal(err)
	}
	secpKey, err := ethcrypto.HexToECDSA("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
	if err != nil {
		t.Fatal(err)
	}
	secp, err := signer.NewDefaultProvider(hex.EncodeToString(ethcrypto.FromECDSA(secpKey)))
	if err != nil {
		t.Fatal(err)
	}
	secpVM := verificationmethod.NewSecp256k1VM(did, "key-2", hex.EncodeToString(ethcrypto.CompressPubkey(&secpKey.PublicKey)))
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(did, p256VM, secpVM))

	const purpose = "assertionMethod"
	opts := []ProofOpt{WithChallenge("n-1"), WithDomain("rp.example")}
	suites := map[string]func(m *JSONMap) error{
		"ecdsa-rdfc-2019": func(m *JSONMap) error {
			return m.AddECDSAProof(p256, did+"#key-1", purpose, opts...)
		},
		"ecdsa-sd-2023 derived": func(m *JSONMap) error {
			if err := m.AddECDSASDBaseProof(p256, did+"#key-1", purpose, []string{"/issuer"}, opts...); err != nil {
				return err
			}
			derived, err := m.DeriveECDSASD([]string{"/credentialSubject"})
			*m = derived
			return err
		},
		"JsonWebSignature2020": func(m *JSONMap) error {
			return m.AddJWSProof(p256, did+"#key-1", purpose, opts...)
		},
		"EcdsaSecp256k1Signature2019": func(m *JSONMap) error {
			return m.AddEcdsaSecp256k1Proof(secp, did+"#key-2", purpose, opts...)
		},
	}
	moves := map[string]struct {
		member string
		move   func(p map[string]interface{}, value interface{})
	}{
		"challenge under @nest": {"challenge", func(p map[string]interface{}, value interface{}) {
			p["@nest"] = map[string]interface{}{"challenge": value}
		}},
		"created under @nest": {"created", func(p map[string]interface{}, value interface{}) {
			p["@nest"] = map[string]interface{}{"created": value}
		}},
		"domain as a full IRI": {"domain", func(p map[string]interface{}, value interface{}) {
			p["https://w3id.org/security#domain"] = value
		}},
	}
	for suite, sign := range suites {
		t.Run(suite, func(t *testing.T) {
			signed := testCredential()
			if err := sign(&signed); err != nil {
				t.Fatal(err)
			}
			if ok, err := signed.VerifyProof(resolver, ""); !ok || err != nil {
				t.Fatalf("the proof as signed: ok=%v err=%v", ok, err)
			}
			for name, tc := range moves {
				doc, err := signed.ToMap()
				if err != nil {
					t.Fatal(err)
				}
				m := JSONMap(doc)
				p := proofObject(t, m)
				value, stated := p[tc.member]
				if !stated {
					continue // an ecdsa-sd-2023 proof states created only
				}
				delete(p, tc.member)
				tc.move(p, value)
				if ok, err := m.VerifyProof(resolver, ""); ok || !errors.Is(err, processor.ErrNotCompactedForm) {
					t.Errorf("%s: ok=%v err=%v, want ErrNotCompactedForm", name, ok, err)
				}
			}
		})
	}
}
