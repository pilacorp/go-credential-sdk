package vc_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// The header of a vc+jwt and vc+sd-jwt: a cty of "JWT" is refused at parse, an
// iss other than the issuer at Verify, before the DID is resolved.
func TestJOSECredential_HeaderRules(t *testing.T) {
	did, priv, resolver := joseSetup(t)
	for typ, token := range map[string]string{
		"vc+jwt":    signedJOSEToken(t, did, priv, resolver),
		"vc+sd-jwt": signedSDJWTToken(t, did, priv, resolver),
	} {
		jwt, rest, combined := strings.Cut(token, "~")
		withHeader := func(member string) string {
			header := fmt.Sprintf(`{"alg":"ES256","typ":%q,"kid":%q%s}`, typ, did+"#key-1", member)
			out := resignES256(t, priv, []byte(header), strings.Split(jwt, ".")[1])
			if combined {
				out += "~" + rest
			}
			return out
		}
		for _, cty := range []string{`"JWT"`, `"application/jwt"`} {
			if _, err := vc.ParseCredential([]byte(withHeader(`,"cty":` + cty))); !errors.Is(err, jws.ErrUnsupportedHeader) {
				t.Errorf("%s, cty %s: err = %v, want jws.ErrUnsupportedHeader", typ, cty, err)
			}
		}
		for member, want := range map[string]error{
			``:                           nil,
			`,"cty":"vc"`:                nil,
			`,"iss":"` + did + `"`:       nil,
			`,"iss":"did:example:other"`: jose.ErrMalformed,
			`,"iss":""`:                  jose.ErrMalformed,
			`,"iss":null`:                jose.ErrMalformed,
			`,"iss":5`:                   jose.ErrMalformed,
		} {
			c, err := vc.ParseCredential([]byte(withHeader(member)))
			if err != nil {
				t.Fatalf("%s, header %s: parse: %v", typ, member, err)
			}
			counting := &countingResolver{inner: resolver}
			if err := c.Verify(vc.WithResolver(counting)); !errors.Is(err, want) {
				t.Errorf("%s, header %s: err = %v, want %v", typ, member, err, want)
			}
			if want != nil && counting.calls != 0 {
				t.Errorf("%s, header %s: the DID was resolved %d times", typ, member, counting.calls)
			}
		}
	}
}

// VC Data Model 1.1 gives a header iss no meaning, so on a JwtProof2020 JWT it
// is ignored (RFC 7515 §4).
func TestJwtProof2020_HeaderIssIsIgnored(t *testing.T) {
	const did = "did:example:signer"
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did,
		vmpkg.NewSecp256k1VM(did, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))))
	body := `"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential"],"issuer":"did:example:signer","issuanceDate":"2024-01-01T00:00:00Z","credentialSubject":{"id":"did:example:s"}`
	input := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256K","typ":"JWT","iss":"did:example:other"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"did:example:signer","vc":{`+body+`}}`))
	digest := sha256.Sum256([]byte(input))
	sig, err := ethcrypto.Sign(digest[:], priv)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := json.Marshal(map[string]string{"type": "JwtProof2020", "jwt": input + "." + base64.RawURLEncoding.EncodeToString(sig[:64])})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vc.ParseCredential([]byte(`{`+body+`,"proof":`+string(proof)+`}`), vc.WithVerifyProof(), vc.WithResolver(resolver)); err != nil {
		t.Errorf("a header iss naming another DID: %v", err)
	}
}
