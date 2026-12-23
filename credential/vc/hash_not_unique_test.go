package vc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// The holder of a credential can write it so that it still verifies and has
// another Hash, whatever its proof. A verifier that looks a Hash up in a list
// of stored or revoked ones has to know it: see the godoc of Hash.
func TestHash_AHolderCanChangeItAndTheCredentialStillVerifies(t *testing.T) {
	type edit struct {
		name  string
		apply func(t *testing.T, doc, proof map[string]interface{})
	}
	twice := edit{"proof listed twice", func(t *testing.T, doc, proof map[string]interface{}) { doc["proof"] = []interface{}{proof, proof} }}
	createdAdded := edit{"created added", func(t *testing.T, _, proof map[string]interface{}) { proof["created"] = "2026-01-02T00:00:00Z" }}
	negated := func(sig []byte, n *big.Int) []byte {
		out := append([]byte(nil), sig...)
		new(big.Int).Sub(n, new(big.Int).SetBytes(sig[32:])).FillBytes(out[32:])
		return out
	}

	for _, tc := range []struct {
		name  string
		sign  func(t *testing.T) ([]byte, vmpkg.ResolverProvider)
		edits []edit
	}{
		{"EcdsaSecp256k1Signature2019", func(t *testing.T) ([]byte, vmpkg.ResolverProvider) {
			const did = "did:example:hash-secp"
			return signedForHash(t, did, secpProvider(t), secpResolver(t, did))
		}, []edit{twice, {"s replaced by n-s", func(t *testing.T, _, proof map[string]interface{}) {
			header, encoded, _ := strings.Cut(proof["jws"].(string), "..")
			sig, err := base64.RawURLEncoding.DecodeString(encoded)
			if err != nil {
				t.Fatal(err)
			}
			proof["jws"] = header + ".." + base64.RawURLEncoding.EncodeToString(negated(sig, ethcrypto.S256().Params().N))
		}}}},
		{"ecdsa-rdfc-2019", func(t *testing.T) ([]byte, vmpkg.ResolverProvider) {
			const did = "did:example:hash-p256"
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			prov, err := signer.NewP256Provider(key)
			if err != nil {
				t.Fatal(err)
			}
			vm, err := vmpkg.NewP256VM(did, "key-1", &key.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			return signedForHash(t, did, prov, vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm)))
		}, []edit{twice, {"s replaced by n-s", func(t *testing.T, _, proof map[string]interface{}) {
			sig, err := vmpkg.DecodeMultibase(proof["proofValue"].(string), 64)
			if err != nil {
				t.Fatal(err)
			}
			proof["proofValue"] = vmpkg.EncodeMultibaseKey(negated(sig, elliptic.P256().Params().N))
		}}}},
		{"JwtProof2020", func(t *testing.T) ([]byte, vmpkg.ResolverProvider) {
			body := map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/examples/v2"},
				"type":              []interface{}{"VerifiableCredential"},
				"issuer":            expiryTestDID,
				"issuanceDate":      "2024-01-01T00:00:00Z",
				"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
			}
			token, resolver := signExpiryJWT(t, map[string]interface{}{"iss": expiryTestDID, "vc": body})
			body["proof"] = map[string]interface{}{"type": "JwtProof2020", "jwt": token}
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			return raw, resolver
		}, []edit{twice, createdAdded}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, resolver := tc.sign(t)
			verifiedHash := func(t *testing.T, apply func(t *testing.T, doc, proof map[string]interface{})) string {
				t.Helper()
				var doc map[string]interface{}
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatal(err)
				}
				apply(t, doc, doc["proof"].(map[string]interface{}))
				edited, err := json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
				cred, err := vc.ParseJSONCredential(edited)
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
					t.Fatalf("verify: %v", err)
				}
				hash, err := cred.Hash()
				if err != nil {
					t.Fatalf("hash: %v", err)
				}
				return hash
			}
			signed := verifiedHash(t, func(_ *testing.T, _, _ map[string]interface{}) {})
			for _, e := range tc.edits {
				t.Run(e.name, func(t *testing.T) {
					if verifiedHash(t, e.apply) == signed {
						t.Fatal("the hash did not change")
					}
				})
			}
		})
	}
}

func signedForHash(t *testing.T, did string, prov signer.SignerProvider, resolver vmpkg.ResolverProvider) ([]byte, vmpkg.ResolverProvider) {
	t.Helper()
	cred, err := vc.ParseJSONCredential(mkSuiteCredentialJSON(did))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(prov, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver)); err != nil {
		t.Fatal(err)
	}
	raw, err := cred.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	return raw, resolver
}
