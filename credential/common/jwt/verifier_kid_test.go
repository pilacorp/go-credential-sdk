package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

// VC-JOSE-COSE §4.2: with no iss the kid MUST be an absolute URL. A bare
// "key-1" is neither absolute nor "#key-1", so it names no method, even when
// the issuer's document holds did#key-1 and the signature is good.
func TestVerifyJWT_BareKidNamesNoMethod(t *testing.T) {
	const did = "did:example:issuer1"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := verificationmethod.NewP256VM(did, "key-1", &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	res := docResolver{verificationmethod.NewDIDDocument(did, vm)}
	sign := func(kid string) string {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"vc+jwt","kid":"` + kid + `"}`))
		input := header + "." + encodePayload(t, map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":              []interface{}{"VerifiableCredential"},
			"issuer":            did,
			"credentialSubject": map[string]interface{}{"id": "did:example:s"},
		})
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	if err := NewJWTVerifier(res).VerifyJWT(sign(did + "#key-1")); err != nil {
		t.Fatalf("absolute kid: %v", err)
	}
	err = NewJWTVerifier(res).VerifyJWT(sign("key-1"))
	if err == nil || !strings.Contains(err.Error(), `verification method "key-1" not found`) {
		t.Fatalf("bare kid: err = %v, want verification method not found", err)
	}
}
