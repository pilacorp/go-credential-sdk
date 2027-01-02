package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// VC-JOSE-COSE §4.2 requires an absolute kid for this URL issuer without
// iss. With iss, the SDK resolves a bare kid as a path.
func TestVerifyJWT_BareKidRequiresIssuer(t *testing.T) {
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
	sign := func(kid string, includeISS bool) string {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"vc+jwt","kid":"` + kid + `"}`))
		claims := map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":              []interface{}{"VerifiableCredential"},
			"issuer":            did,
			"credentialSubject": map[string]interface{}{"id": "did:example:s"},
		}
		if includeISS {
			claims["iss"] = did
		}
		input := header + "." + encodePayload(t, claims)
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

	if err := NewJWTVerifier(res).VerifyJWT(sign(did+"#key-1", false)); err != nil {
		t.Fatalf("absolute kid: %v", err)
	}
	err = NewJWTVerifier(res).VerifyJWT(sign("key-1", false))
	if !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), `relative kid "key-1" requires an iss claim`) {
		t.Fatalf("bare kid: err = %v, want ErrMalformed that asks for iss", err)
	}

	// With iss, the signature must verify with the path key even when a
	// different key occupies the fragment with the same name.
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fragment, err := verificationmethod.NewP256VM(did, "key-1", &other.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	vm.ID, vm.Type = "key-1", "JsonWebKey"
	res = docResolver{verificationmethod.NewDIDDocument(did, fragment, vm)}
	if err := NewJWTVerifier(res).VerifyJWT(sign("key-1", true)); err != nil {
		t.Fatalf("bare kid with iss: %v", err)
	}
}
