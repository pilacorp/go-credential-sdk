package vc_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// A credential's JwtProof2020 JWT is compared with its issuer, so it must
// carry the vc claim. A JWT that carries vp is bound to holder instead, which
// would let anyone sign a credential naming another issuer. Neither the
// expected purpose nor the document's type may turn the credential into a
// presentation, and a vc claim typed as a presentation is refused.
func TestJwtProof2020_CredentialRefusesVpClaim(t *testing.T) {
	const signer = "did:example:signer"
	const victim = "did:example:victim"
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(signer,
		verificationmethod.NewSecp256k1VM(signer, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))))
	credential := func(t *testing.T, claim, typ, issuer string) []byte {
		t.Helper()
		body := map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":              []interface{}{typ},
			"issuer":            issuer,
			"holder":            signer,
			"issuanceDate":      "2024-01-01T00:00:00Z",
			"credentialSubject": map[string]interface{}{"id": "did:example:subject", "name": "Alice"},
		}
		h, _ := json.Marshal(map[string]interface{}{"alg": "ES256K", "typ": "JWT"})
		c, _ := json.Marshal(map[string]interface{}{"iss": signer, claim: body, "iat": 1704067200})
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
	if _, err := vc.ParseCredential(credential(t, "vc", "VerifiableCredential", signer), vc.WithVerifyProof(), vc.WithResolver(resolver)); err != nil {
		t.Fatalf("a credential its issuer signed is refused, the test would prove nothing: %v", err)
	}
	for _, c := range []struct {
		name, claim, typ, issuer, purpose, want string
	}{
		{"expected purpose authentication", "vp", "VerifiableCredential", victim, "authentication", "proof on a credential is checked under assertionMethod"},
		{"vp claim, type names a credential", "vp", "VerifiableCredential", victim, "", "has no vc claim"},
		{"vp claim, type names a presentation", "vp", "VerifiablePresentation", victim, "", "type must include VerifiableCredential"},
		{"vc claim, type names a presentation", "vc", "VerifiablePresentation", signer, "", "type must include VerifiableCredential"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := vc.ParseCredential(credential(t, c.claim, c.typ, c.issuer), vc.WithVerifyProof(), vc.WithResolver(resolver), vc.WithExpectedProofPurpose(c.purpose))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want an error naming %q", err, c.want)
			}
		})
	}
}
