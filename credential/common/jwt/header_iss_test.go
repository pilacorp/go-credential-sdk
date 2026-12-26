package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// VC-JOSE-COSE §4.1.2 binds a header iss to the issuer of a vc+jwt or
// vc+sd-jwt. No standard gives it a meaning on a VC 1.1 JWT, and §4.1.2 names
// no holder, so there RFC 7515 §4 has it ignored.
func TestVerifyJWT_HeaderIssOfAnotherDID(t *testing.T) {
	const did = "did:example:signer"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := verificationmethod.NewP256VM(did, "key-1", &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	verifier := NewJWTVerifier(docResolver{verificationmethod.NewDIDDocument(did, vm)})
	verify := func(typ, iss string, payload map[string]interface{}) error {
		t.Helper()
		header, err := json.Marshal(map[string]interface{}{"alg": "ES256", "typ": typ, "kid": did + "#key-1", "iss": iss})
		if err != nil {
			t.Fatal(err)
		}
		input := base64.RawURLEncoding.EncodeToString(header) + "." + encodePayload(t, payload)
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return verifier.VerifyJWT(input + "." + base64.RawURLEncoding.EncodeToString(sig))
	}

	credential := map[string]interface{}{"type": []interface{}{"VerifiableCredential"}, "issuer": did}
	presentation := map[string]interface{}{"type": []interface{}{"VerifiablePresentation"}, "holder": did}
	for _, tc := range []struct {
		typ     string
		payload map[string]interface{}
		refused bool
	}{
		{"vc+jwt", credential, true},
		{"application/VC+JWT", credential, true},
		{"vc+sd-jwt", credential, true},
		{"vp+jwt", presentation, false},
		{"vp+sd-jwt", presentation, false},
		{"JWT", map[string]interface{}{"iss": did, "vc": credential}, false},
		{"JWT", map[string]interface{}{"iss": did, "vp": presentation}, false},
	} {
		if err := verify(tc.typ, did, tc.payload); err != nil {
			t.Errorf("typ %s, iss the signer: %v", tc.typ, err)
		}
		err := verify(tc.typ, "did:example:other", tc.payload)
		if tc.refused && !errors.Is(err, jose.ErrMalformed) || !tc.refused && err != nil {
			t.Errorf("typ %s, iss another DID: err = %v, refused = %v", tc.typ, err, tc.refused)
		}
	}
}
