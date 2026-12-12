package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// encoding/json matches a struct field in any case, so a credential under
// "VerifiableCredential" reaches a consumer's struct while WithVCValidation,
// which reads verifiableCredential, never verifies it. Every route refuses the
// presentation when it is parsed, whatever options are passed.
func TestCredentialMember_CaseVariantRefusedAtParse(t *testing.T) {
	const did = "did:example:case-variant-vp"
	_, prov := joseVPFixture(t, did)
	coseKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	forged := map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            "did:example:victim",
		"credentialSubject": map[string]interface{}{"id": did},
	}
	routes := map[string]func(t *testing.T, doc map[string]interface{}) error{
		"JSON-LD": func(t *testing.T, doc map[string]interface{}) error {
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			_, err = vp.ParseJSONPresentation(raw)
			return err
		},
		"vp+jwt": func(t *testing.T, doc map[string]interface{}) error {
			_, err := vp.ParseJOSEPresentation(signJOSEVP(t, prov, did+"#key-1", doc))
			return err
		},
		"VC 1.1 JWT": func(t *testing.T, doc map[string]interface{}) error {
			claims, err := json.Marshal(map[string]interface{}{"iss": did, "vp": doc})
			if err != nil {
				t.Fatal(err)
			}
			enc := base64.RawURLEncoding.EncodeToString
			_, err = vp.ParseJWTPresentation(enc([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + enc(claims) + ".c2ln")
			return err
		},
		"vp+cose": func(t *testing.T, doc map[string]interface{}) error {
			payload, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: did + "#key-1", Typ: "application/vp+cose",
				Claims: &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())}}, payload, signP256COSE(coseKey))
			if err != nil {
				t.Fatal(err)
			}
			_, err = vp.ParseCOSEPresentation(msg)
			return err
		},
	}
	for name, parse := range routes {
		t.Run(name, func(t *testing.T) {
			doc := func() map[string]interface{} {
				return map[string]interface{}{
					"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
					"type":     []interface{}{"VerifiablePresentation"},
					"holder":   did,
				}
			}
			if err := parse(t, doc()); err != nil {
				t.Fatalf("the presentation without the member is refused, the test would prove nothing: %v", err)
			}
			for _, member := range []string{"VerifiableCredential", "verifiablecredential"} {
				d := doc()
				d[member] = []interface{}{forged}
				if err := parse(t, d); err == nil || !strings.Contains(err.Error(), "differs from verifiableCredential only by case") {
					t.Errorf("%s: err = %v, want it refused", member, err)
				}
			}
		})
	}
}
