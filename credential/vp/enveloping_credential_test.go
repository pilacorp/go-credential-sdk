package vp_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// VCDM 2.0 §4.13: verifiableCredential values MUST NOT be strings. A JWT or
// vc+jwt credential serializes to one, and a JSON presentation's Data
// Integrity proof could not cover it, so building one must be refused.
func TestNewJSONPresentationRefusesEnvelopingCredential(t *testing.T) {
	const issuerDID = "did:nda:testnet:0x8b3b1dee8e00cb95f8b2a1d1a9a7cb8fe7d490ce"
	_, jwtVC := createTestCredentials(t, issuerDID, "e5c9a597b20e13627a3850d38439b61ec9ee7aefd77c7cb6c01dc3866e1db19a")

	const joseDID = "did:example:json-vp-with-jose-vc"
	resolver, prov := joseVPFixture(t, joseDID)
	joseVC, err := vc.NewJOSECredential(joseVPCredentialContents(joseDID),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new jose cred: %v", err)
	}
	if err := joseVC.AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign jose cred: %v", err)
	}

	for name, cred := range map[string]vc.Credential{"JWT": jwtVC, "vc+jwt": joseVC} {
		t.Run(name, func(t *testing.T) {
			_, err := vp.NewJSONPresentation(vp.PresentationContents{
				Context:               []interface{}{"https://www.w3.org/ns/credentials/v2"},
				ID:                    "urn:uuid:json-vp-with-enveloped-vc",
				Types:                 []string{"VerifiablePresentation"},
				Holder:                issuerDID,
				VerifiableCredentials: []vc.Credential{cred},
			})
			if !errors.Is(err, vp.ErrCredentialNotObject) {
				t.Fatalf("err = %v, want ErrCredentialNotObject", err)
			}
			if !strings.Contains(err.Error(), "credential at index 0") || !strings.Contains(err.Error(), "NewJOSEPresentation") {
				t.Fatalf("err = %v, want the index and the presentation type to use", err)
			}
		})
	}
}

// Parsing still accepts such a presentation, but signing it must be refused
// before any DID resolution, whether the value is a list or a single string.
func TestJSONPresentationRefusesToSignEnvelopingCredential(t *testing.T) {
	for name, value := range map[string]string{
		"list":   `["eyJhbGciOiJFUzI1NiJ9.e30.sig"]`,
		"single": `"eyJhbGciOiJFUzI1NiJ9.e30.sig"`,
	} {
		t.Run(name, func(t *testing.T) {
			raw := `{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiablePresentation"],` +
				`"holder":"did:example:holder","verifiableCredential":` + value + `}`
			pres, err := vp.ParseJSONPresentation([]byte(raw))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if _, err := pres.GetSigningInput(); !errors.Is(err, vp.ErrCredentialNotObject) {
				t.Fatalf("GetSigningInput err = %v, want ErrCredentialNotObject", err)
			}
			// No resolver is set: reaching DID resolution would fail with another error.
			err = pres.AddProof("e5c9a597b20e13627a3850d38439b61ec9ee7aefd77c7cb6c01dc3866e1db19a")
			if !errors.Is(err, vp.ErrCredentialNotObject) {
				t.Fatalf("AddProof err = %v, want ErrCredentialNotObject", err)
			}
		})
	}
}

// A received JSON presentation that carries a JWT is refused under the same
// rule as building one, whatever Data Integrity proof it carries and before
// that proof is checked. The legacy proof here verifies: its canonical form
// drops the string, so it covers no credential.
func TestVerifyJSONPresentationRefusesEnvelopingCredential(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	const holder = "did:example:json-vp-holding-a-jwt"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holder,
		vmpkg.NewSecp256k1VM(holder, "key-1", hex.EncodeToString(crypto.FromECDSAPub(&key.PublicKey)))))
	body := func() map[string]interface{} {
		return map[string]interface{}{
			"@context":             []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"id":                   "urn:uuid:json-vp-holding-a-jwt",
			"type":                 []interface{}{"VerifiablePresentation"},
			"holder":               holder,
			"verifiableCredential": []interface{}{"eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJKV1QifQ.eyJzdWIiOiJBIn0.c2lnQQ"},
		}
	}
	m := jsonmap.JSONMap(body())
	digest, err := m.LegacyHexCanonicalize()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.Sign(digest, key)
	if err != nil {
		t.Fatal(err)
	}
	proof := func(typ, vm string, extra map[string]interface{}) map[string]interface{} {
		p := map[string]interface{}{"type": typ, "created": "2026-01-01T00:00:00Z",
			"proofPurpose": "authentication", "verificationMethod": vm}
		for k, v := range extra {
			p[k] = v
		}
		return p
	}
	vm := holder + "#key-1"
	verify := func(t *testing.T, p map[string]interface{}) error {
		b := body()
		b["proof"] = p
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		pres, err := vp.ParseJSONPresentation(raw)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return pres.Verify(vp.WithResolver(resolver), vp.WithSkipVCValidation())
	}
	for name, p := range map[string]map[string]interface{}{
		"legacy hex, valid": proof("DataIntegrityProof", vm, map[string]interface{}{
			"cryptosuite": "ecdsa-rdfc-2019", "proofValue": hex.EncodeToString(sig[:64])}),
		"legacy hex, wrong signature": proof("DataIntegrityProof", vm, map[string]interface{}{
			"cryptosuite": "ecdsa-rdfc-2019", "proofValue": strings.Repeat("00", 64)}),
		"legacy hex, unknown method": proof("DataIntegrityProof", holder+"#key-9", map[string]interface{}{
			"cryptosuite": "ecdsa-rdfc-2019", "proofValue": hex.EncodeToString(sig[:64])}),
		"multibase ecdsa-rdfc-2019": proof("DataIntegrityProof", vm, map[string]interface{}{
			"cryptosuite": "ecdsa-rdfc-2019", "proofValue": "z3FXQjecWufY46yg5abdVZsXqLhxhueuSoZgNSARiKBk9czhSePTFehP8c3PGfb6a22gkfUKKiZsYFKiv"}),
		"ecdsa-sd-2023": proof("DataIntegrityProof", vm, map[string]interface{}{
			"cryptosuite": "ecdsa-sd-2023", "proofValue": "u2V0AhVhA"}),
		"EcdsaSecp256k1Signature2019": proof("EcdsaSecp256k1Signature2019", vm, map[string]interface{}{
			"jws": "eyJhbGciOiJFUzI1NksiLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCJdfQ..c2ln"}),
		"JsonWebSignature2020": proof("JsonWebSignature2020", vm, map[string]interface{}{
			"jws": "eyJhbGciOiJFUzI1NksiLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCJdfQ..c2ln"}),
	} {
		t.Run(name, func(t *testing.T) {
			if err := verify(t, p); !errors.Is(err, vp.ErrCredentialNotObject) {
				t.Fatalf("err = %v, want ErrCredentialNotObject", err)
			}
		})
	}
	// VCDM 1.1 carries a JWT in a presentation secured by a JWT.
	t.Run("JwtProof2020 only", func(t *testing.T) {
		err := verify(t, map[string]interface{}{"type": "JwtProof2020", "jwt": "a.b.c"})
		if err == nil || errors.Is(err, vp.ErrCredentialNotObject) {
			t.Fatalf("err = %v, want a JWT proof error", err)
		}
	})
}
