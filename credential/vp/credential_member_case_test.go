package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// The VC contexts define VerifiableCredential, as a type, so a presentation can
// hold a member of that name under them alone. Verify, asked to verify the
// credentials, does not take it for verifiableCredential: a token that is no
// credential passes there, and a credential without a proof is refused under the
// exact name.
func TestVerify_VerifiableCredentialIsNotTheCredentialMember(t *testing.T) {
	const did, didK1 = "did:example:credential-member", "did:example:credential-member-k1"
	resolver, prov := joseVPFixture(t, did)
	k1 := newConfK1(t, didK1)
	document := func(context, holder, member string) map[string]interface{} {
		var value interface{} = "e30.e30.c2ln"
		if member == "verifiableCredential" {
			value = map[string]interface{}{"@context": []interface{}{context}, "type": []interface{}{"VerifiableCredential"},
				"issuer": "did:example:victim", "credentialSubject": map[string]interface{}{"id": holder}}
		}
		return map[string]interface{}{"@context": []interface{}{context}, "type": []interface{}{"VerifiablePresentation"},
			"holder": holder, member: []interface{}{value}}
	}
	const v1, v2 = "https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2"
	opts := []vp.PresentationOpt{vp.WithVerifyProof(), vp.WithVCValidation()}
	for route, verify := range map[string]func(t *testing.T, member string) error{
		"JSON": func(t *testing.T, member string) error {
			doc := jsonmap.JSONMap(document(v2, did, member))
			if err := doc.AddECDSAProof(prov, did+"#key-1", "authentication"); err != nil {
				t.Fatal(err)
			}
			_, err := vp.ParsePresentation(object(t, doc), append(opts, vp.WithResolver(resolver))...)
			return err
		},
		"vp+jwt": func(t *testing.T, member string) error {
			_, err := vp.ParsePresentation([]byte(signJOSEVP(t, prov, did+"#key-1", document(v2, did, member))), append(opts, vp.WithResolver(resolver))...)
			return err
		},
		"vp+cose": func(t *testing.T, member string) error {
			msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, ContentType: "application/vp", Kid: did + "#key-1", Typ: "application/vp+cose"},
				object(t, document(v2, did, member)), prov.Sign)
			if err != nil {
				t.Fatal(err)
			}
			_, err = vp.ParseCOSEPresentation(msg, append(opts, vp.WithResolver(resolver))...)
			return err
		},
		"VP 1.1 JWT": func(t *testing.T, member string) error {
			token := k1.sign(t, map[string]interface{}{"iss": didK1, "vp": document(v1, didK1, member)})
			_, err := vp.ParsePresentation([]byte(token), append(opts, vp.WithResolver(k1.resolver))...)
			return err
		},
	} {
		t.Run(route, func(t *testing.T) {
			if err := verify(t, "VerifiableCredential"); err != nil {
				t.Errorf("VerifiableCredential: %v", err)
			}
			if err := verify(t, "verifiableCredential"); err == nil {
				t.Error("verifiableCredential: a credential without a proof was accepted")
			}
		})
	}
}

// The credentials of a presentation are those under verifiableCredential, by that
// exact name (JSON-LD 1.1 §1.7, RFC 7519 §7.3). On every route a member in other
// letters is another member: it carries no credential, and hides none.
func TestCredentialMember_IsReadByItsExactName(t *testing.T) {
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
				if err := parse(t, d); err != nil {
					t.Errorf("%s: %v", member, err)
				}
				d["verifiableCredential"] = []interface{}{}
				if err := parse(t, d); !errors.Is(err, vp.ErrNonConformingDocument) {
					t.Errorf("%s beside an empty verifiableCredential: err = %v, want ErrNonConformingDocument", member, err)
				}
			}
		})
	}
}
