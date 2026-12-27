package ecdsasd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
)

// The type v1.15.1 released CreateBaseProof with.
var _ func(map[string]interface{}, map[string]interface{}, []string, signer.SignerProvider, ...*ecdsa.PublicKey) (string, error) = CreateBaseProof

// recoverySigner returns r||s followed by a recovery byte.
type recoverySigner struct{ inner signer.SignerProvider }

func (s recoverySigner) Sign(digest []byte) ([]byte, error) {
	sig, err := s.inner.Sign(digest)
	return append(sig, 1), err
}

// The issuer's key is optional; one that is given is checked, and only the first
// is read. A signer may append a recovery byte. A context the SDK does not bundle
// needs CreateBaseProofWithOptions.
func TestCreateBaseProof_ReleasedCalls(t *testing.T) {
	issuerSigner, issuerPub := w3cIssuer(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]interface{}{
		"@context": "https://www.w3.org/ns/credentials/v2",
		"type":     "VerifiableCredential",
		"issuer":   "https://example.org/issuer",
	}
	config := w3cProofConfig(w3cLoadExpected(t), doc["@context"])
	for name, tc := range map[string]struct {
		keys         []*ecdsa.PublicKey
		recoveryByte bool
		refused      bool
	}{
		"no key":                         {},
		"nil key":                        {keys: []*ecdsa.PublicKey{nil}},
		"the issuer's key":               {keys: []*ecdsa.PublicKey{issuerPub}},
		"a second key":                   {keys: []*ecdsa.PublicKey{issuerPub, &other.PublicKey}},
		"another key":                    {keys: []*ecdsa.PublicKey{&other.PublicKey}, refused: true},
		"another key, listed":            {keys: []*ecdsa.PublicKey{&other.PublicKey, issuerPub}, refused: true},
		"recovery byte, no key":          {recoveryByte: true},
		"recovery byte, issuer's key":    {keys: []*ecdsa.PublicKey{issuerPub}, recoveryByte: true},
		"recovery byte, and another key": {keys: []*ecdsa.PublicKey{&other.PublicKey}, recoveryByte: true, refused: true},
	} {
		by := issuerSigner
		if tc.recoveryByte {
			by = recoverySigner{issuerSigner}
		}
		value, err := CreateBaseProof(doc, config, []string{"/issuer"}, by, tc.keys...)
		if tc.refused {
			if err == nil {
				t.Errorf("%s: a signature the key does not verify was returned", name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := VerifyBaseProof(doc, config, value, issuerPub); err != nil {
			t.Errorf("%s: verify: %v", name, err)
		}
	}

	doc["@context"] = []interface{}{doc["@context"], "https://contexts.invalid/a"}
	if _, err := CreateBaseProof(doc, config, nil, issuerSigner); !errors.Is(err, processor.ErrNoContextLoader) {
		t.Errorf("a context that is not bundled: err = %v, want ErrNoContextLoader", err)
	}
}
