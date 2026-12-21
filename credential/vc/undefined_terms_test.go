package vc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

const (
	undefinedTermsV2Ctx = "https://www.w3.org/ns/credentials/undefined-terms/v2"
	undefinedTermsDID   = "did:nda:testnet:undefined-terms-vc"
)

// noNetworkTransport refuses every request, so a context that is not bundled
// fails the test instead of being fetched.
type noNetworkTransport struct{}

func (noNetworkTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("network access is forbidden: %s", r.URL)
}

// VCDM 2.0 §5.2: undefined-terms/v2 is the last value of @context. A VC that
// names it signs and verifies with no network on P-256 (ecdsa-rdfc-2019) and
// secp256k1 (EcdsaSecp256k1Signature2019), and the suite context the signer
// adds goes before it.
func TestUndefinedTermsV2_VC_SignVerify_NoNetwork(t *testing.T) {
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Prov, err := signer.NewP256Provider(p256Priv)
	if err != nil {
		t.Fatal(err)
	}
	p256VM, err := verificationmethod.NewP256VM(undefinedTermsDID, "key-p256", &p256Priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	secpPriv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	secpProv, err := signer.NewDefaultProvider(hex.EncodeToString(ethcrypto.FromECDSA(secpPriv)))
	if err != nil {
		t.Fatal(err)
	}
	secpVM := verificationmethod.NewSecp256k1VM(undefinedTermsDID, "key-secp",
		hex.EncodeToString(ethcrypto.FromECDSAPub(&secpPriv.PublicKey)))
	resolver := verificationmethod.NewStaticResolver(
		verificationmethod.NewDIDDocument(undefinedTermsDID, p256VM, secpVM))

	processor.SetDocumentLoaderHTTPClient(&http.Client{Transport: noNetworkTransport{}})
	t.Cleanup(func() { processor.SetDocumentLoaderHTTPClient(nil) })

	for _, tc := range []struct {
		name     string
		key      string
		prov     signer.SignerProvider
		suiteCtx string
	}{
		{name: "P-256", key: "key-p256", prov: p256Prov},
		{name: "secp256k1", key: "key-secp", prov: secpProv,
			suiteCtx: "https://w3id.org/security/suites/secp256k1-2019/v1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cred, err := vc.NewJSONCredential(vc.CredentialContents{
				Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", undefinedTermsV2Ctx},
				ID:        "urn:uuid:undefined-terms-vc-" + tc.key,
				Types:     []string{"VerifiableCredential"},
				Issuer:    undefinedTermsDID,
				ValidFrom: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
				Subject: []vc.Subject{{
					ID:           "did:nda:testnet:subject",
					CustomFields: map[string]interface{}{"name": "Test"},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := cred.AddProofByProvider(tc.prov,
				vc.WithVerificationMethodKey(tc.key), vc.WithResolver(resolver)); err != nil {
				t.Fatalf("sign: %v", err)
			}
			raw, err := cred.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(raw)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := vc.ParseJSONCredential(b)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
				t.Fatalf("verify: %v", err)
			}

			var doc struct {
				Context []string `json:"@context"`
			}
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			last := len(doc.Context) - 1
			if last < 1 || doc.Context[last] != undefinedTermsV2Ctx {
				t.Fatalf("@context = %v, want %s last", doc.Context, undefinedTermsV2Ctx)
			}
			if tc.suiteCtx != "" && doc.Context[last-1] != tc.suiteCtx {
				t.Fatalf("@context = %v, want %s just before undefined-terms/v2", doc.Context, tc.suiteCtx)
			}
		})
	}
}

// Issue #168: a credential issued with examples/v2 keeps verifying and keeps
// its Hash(), which authen-service stores as the credential's anchor key. The
// fixtures were signed with SDK v1.14.0 (go-auth-sdk pins it; authen-service
// is on v1.14.1, which gives the same hashes), and the hashes are the ones
// v1.14.0 computed for them.
func TestExamplesV2Credential_VerifiesWithSameHash(t *testing.T) {
	const did = "did:nda:testnet:examples-v2-fixture"
	p256Pub, err := hex.DecodeString("0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), p256Pub)
	if err != nil {
		t.Fatal(err)
	}
	p256VM, err := verificationmethod.NewP256VM(did, "key-p256", pub)
	if err != nil {
		t.Fatal(err)
	}
	secpVM := verificationmethod.NewSecp256k1VM(did, "key-secp",
		"044e3b81af9c2234cad09d679ce6035ed1392347ce64ce405f5dcd36228a25de6e47fd35c4215d1edf53e6f83de344615ce719bdb0fd878f6ed76f06dd277956de")
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(did, p256VM, secpVM))

	processor.SetDocumentLoaderHTTPClient(&http.Client{Transport: noNetworkTransport{}})
	t.Cleanup(func() { processor.SetDocumentLoaderHTTPClient(nil) })

	for _, tc := range []struct{ file, hash string }{
		{"testdata/examples-v2-p256.json", "e2f35e668bcb0e2522d260a5e47579642d24b052f5290bca71ca9845325ca173"},
		{"testdata/examples-v2-secp256k1.json", "8a5e2c61af4421213f0913308e95c3bf4be05b6e975d1cdfd9d5aa38e2cb84f3"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(tc.file)
			if err != nil {
				t.Fatal(err)
			}
			cred, err := vc.ParseJSONCredential(raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if got, err := cred.Hash(); err != nil || got != tc.hash {
				t.Fatalf("Hash() = %q, %v; want %q", got, err, tc.hash)
			}
		})
	}
}
