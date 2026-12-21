package vc

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

// Credentials another implementation issued verify here. testdata/digitalbazaar.json
// names the Digital Bazaar packages that signed them; each one also verifies
// there, the ecdsa-sd-2023 ones being derived proofs. Under ecdsa-sd-2023 that
// library fails to issue the lists case and refuses its own proof over the text
// <urn:bnid:b0>, so those two have an ecdsa-rdfc-2019 vector only.
func TestVerify_DigitalBazaarVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/digitalbazaar.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		VerificationMethod string                     `json:"verificationMethod"`
		PublicKeyMultibase string                     `json:"publicKeyMultibase"`
		Credentials        map[string]json.RawMessage `json:"credentials"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Credentials) != 18 {
		t.Fatalf("%d vectors, want 18", len(file.Credentials))
	}
	pub, err := vmpkg.ECPubFromMultibase(file.PublicKeyMultibase)
	if err != nil {
		t.Fatal(err)
	}
	did, fragment, _ := strings.Cut(file.VerificationMethod, "#")
	vm, err := vmpkg.NewP256VM(did, fragment, pub)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))
	for name, cred := range file.Credentials {
		t.Run(name, func(t *testing.T) {
			// Each vector names a context of its own: a verifier approves it
			// (VC Data Integrity 1.0 §4.6) before it reads the credential.
			var doc struct {
				Context interface{} `json:"@context"`
			}
			if err := json.Unmarshal(cred, &doc); err != nil {
				t.Fatal(err)
			}
			if _, err := ParseCredential(cred, WithResolver(resolver), WithVerifyProof(), WithKnownContexts(doc.Context)); err != nil {
				t.Fatal(err)
			}
		})
	}
}
