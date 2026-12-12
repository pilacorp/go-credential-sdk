package vp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// A presentation's JwtProof2020 JWT is compared with its holder, so it must
// carry the vp claim. A JWT that carries vc is bound to issuer instead, which
// would let anyone sign a presentation naming another holder. Neither the
// expected purpose nor the document's type may turn the presentation into a
// credential, and a vp claim typed as a credential is refused.
func TestVP_JwtProof2020_RefusesVcClaim(t *testing.T) {
	const signer = "did:example:signer"
	const victim = "did:example:victim"
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(signer,
		vmpkg.NewSecp256k1VM(signer, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))))
	presentation := func(t *testing.T, claim, typ, holder string) []byte {
		t.Helper()
		body := map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":              []interface{}{typ},
			"holder":            holder,
			"issuer":            signer,
			"issuanceDate":      "2024-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		}
		h, _ := json.Marshal(map[string]interface{}{"alg": "ES256K", "typ": "JWT"})
		c, _ := json.Marshal(map[string]interface{}{"iss": signer, "aud": testVerifierAudience, claim: body, "iat": 1704067200})
		input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
		digest := sha256.Sum256([]byte(input))
		sig, err := ethcrypto.Sign(digest[:], priv)
		if err != nil {
			t.Fatal(err)
		}
		doc := map[string]interface{}{"proof": map[string]interface{}{"type": "JwtProof2020", "jwt": input + "." + base64.RawURLEncoding.EncodeToString(sig[:64])}}
		for k, v := range body {
			doc[k] = v
		}
		raw, _ := json.Marshal(doc)
		return raw
	}
	if _, err := vp.ParseJSONPresentation(presentation(t, "vp", "VerifiablePresentation", signer), vp.WithVerifyProof(), vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("a presentation its holder signed is refused, the test would prove nothing: %v", err)
	}
	for _, c := range []struct {
		name, claim, typ, holder, purpose, want string
	}{
		{"expected purpose assertionMethod", "vc", "VerifiablePresentation", victim, "assertionMethod", "proof on a presentation is checked under authentication"},
		{"vc claim, type names a presentation", "vc", "VerifiablePresentation", victim, "", "has no vp claim"},
		{"vc claim, type names a credential", "vc", "VerifiableCredential", victim, "", "type must include VerifiablePresentation"},
		{"vp claim, type names a credential", "vp", "VerifiableCredential", signer, "", "type must include VerifiablePresentation"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := vp.ParseJSONPresentation(presentation(t, c.claim, c.typ, c.holder), vp.WithVerifyProof(), vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience), vp.WithExpectedProofPurpose(c.purpose))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want an error naming %q", err, c.want)
			}
		})
	}
}
