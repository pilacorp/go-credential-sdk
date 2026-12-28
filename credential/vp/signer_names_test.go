package vp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didjwtvc"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// signerReader is what an ordinary consumer declares for the names of a signer.
type signerReader struct {
	Issuer party  `json:"issuer"`
	Holder party  `json:"holder"`
	Iss    string `json:"iss"`
	VC     struct {
		Issuer party `json:"issuer"`
	} `json:"vc"`
	VP struct {
		Holder party `json:"holder"`
	} `json:"vp"`
	Proof struct {
		VerificationMethod string `json:"verificationMethod"`
	} `json:"proof"`
}

// party is an issuer or a holder: a DID, or an object with an id.
type party string

func (p *party) UnmarshalJSON(b []byte) error {
	if b[0] == '"' {
		return json.Unmarshal(b, (*string)(p))
	}
	var o struct {
		ID string `json:"id"`
	}
	err := json.Unmarshal(b, &o)
	*p = party(o.ID)
	return err
}

// object writes members in the order given, since encoding/json keeps the last
// match: "k", v, "k", v...
func object(t *testing.T, members ...interface{}) json.RawMessage {
	t.Helper()
	var parts []string
	for i := 0; i < len(members); i += 2 {
		v, err := json.Marshal(members[i+1])
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, fmt.Sprintf("%q:%s", members[i], v))
	}
	return json.RawMessage("{" + strings.Join(parts, ",") + "}")
}

// The signer signs with its own key under its own DID, and names a victim under
// a name that differs only by case from one that says who signed. A Go struct
// reads the victim, so no format that reads a signer from the name verifies it.
func TestVerify_RefusesASecondNameForTheSigner(t *testing.T) {
	const (
		signs, signsK1, victim = "did:example:names-signer", "did:example:names-signer-k1", "did:example:names-victim"
		v1, v2, undefinedTerms = "https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"
	)
	resolver, prov := joseVPFixture(t, signs)
	k1 := newConfK1(t, signsK1)
	b64 := base64.RawURLEncoding.EncodeToString
	token := func(typ string, body []byte) string {
		input := b64(object(t, "alg", "ES256", "typ", typ, "kid", signs+"#key-1")) + "." + b64(body)
		sig, err := jwt.NewJWTSigner(prov).SignString(input)
		if err != nil {
			t.Fatal(err)
		}
		return input + "." + sig
	}
	coseSign1 := func(kind string, body []byte) []byte {
		msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, ContentType: "application/" + kind, Kid: signs + "#key-1",
			Typ: "application/" + kind + "+cose"}, body, prov.Sign)
		if err != nil {
			t.Fatal(err)
		}
		return msg
	}

	for _, side := range []struct {
		kind, typ, party, variant, purpose string
		verify, verifyK1, verifyCOSE       func([]byte) error
	}{
		{"vc", "VerifiableCredential", "issuer", "Issuer", "assertionMethod",
			func(b []byte) error {
				_, err := vc.ParseCredential(b, vc.WithResolver(resolver), vc.WithVerifyProof())
				return err
			},
			func(b []byte) error {
				_, err := vc.ParseCredential(b, vc.WithResolver(k1.resolver), vc.WithVerifyProof())
				return err
			},
			func(b []byte) error {
				_, err := vc.ParseCOSECredential(b, vc.WithResolver(resolver), vc.WithVerifyProof())
				return err
			}},
		{"vp", "VerifiablePresentation", "holder", "Holder", "authentication",
			func(b []byte) error {
				_, err := vp.ParsePresentation(b, vp.WithResolver(resolver), vp.WithVerifyProof())
				return err
			},
			func(b []byte) error {
				_, err := vp.ParsePresentation(b, vp.WithResolver(k1.resolver), vp.WithVerifyProof())
				return err
			},
			func(b []byte) error {
				_, err := vp.ParseCOSEPresentation(b, vp.WithResolver(resolver), vp.WithVerifyProof())
				return err
			}},
	} {
		// The members of the document beside its party and the variant.
		base := func(context ...interface{}) []interface{} {
			m := []interface{}{"@context", context, "type", []interface{}{side.typ}}
			if side.kind == "vc" {
				m = append(m, "credentialSubject", map[string]interface{}{"id": "did:example:subject"})
			}
			return m
		}
		byParty := func(did, id string) interface{} {
			if id == "" {
				return did
			}
			return object(t, "id", did, id, victim)
		}
		nested := map[string]interface{}{side.party: victim}
		names := []struct {
			name   string
			id     string        // the variant is inside the party
			member []interface{} // the variant is beside it
		}{
			{name: ""}, // verifies, so the variant alone is what the others are refused for
			{name: side.variant, member: []interface{}{side.variant, victim}},
			{name: "ID", id: "ID"},
			{name: "Iss", member: []interface{}{"Iss", victim}},
			{name: strings.ToUpper(side.kind), member: []interface{}{strings.ToUpper(side.kind), nested}},
			{name: "Proof", member: []interface{}{"Proof", map[string]interface{}{"verificationMethod": victim + "#key-1"}}},
		}
		for _, n := range names {
			check := func(format string, received []byte, err error) {
				t.Helper()
				if n.name == "" {
					if err != nil {
						t.Errorf("%s: %v", format, err)
					}
					return
				}
				var read signerReader
				if err := json.Unmarshal(received, &read); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(fmt.Sprint(read), victim) {
					t.Errorf("%s, %s: a struct reads %+v, not the victim: the row shows no attack", format, n.name, read)
				}
				if !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), `"`+n.name+`"`) || !strings.Contains(err.Error(), "only by case") {
					t.Errorf("%s, %s: err = %v, want it refused", format, n.name, err)
				}
			}

			// Iss and VC in a JSON document are terms like any other, and so is Proof
			// in a token.
			if n.name != "Iss" && n.name != strings.ToUpper(side.kind) {
				doc := jsonmap.JSONMap{}
				whole := append(append(base(v2, undefinedTerms), side.party, byParty(signs, n.id)), n.member...)
				if err := json.Unmarshal(object(t, whole...), &doc); err != nil {
					t.Fatal(err)
				}
				if err := doc.AddECDSAProof(prov, signs+"#key-1", side.purpose); err != nil {
					t.Fatal(err)
				}
				body := object(t, append([]interface{}{"proof", doc["proof"]}, whole...)...)
				check(side.kind+" JSON", body, side.verify(body))
			}
			if n.name == "Proof" {
				continue
			}

			// Every term is defined, so only the name can be what is refused.
			whole := object(t, append(append(base(v2, undefinedTerms), side.party, byParty(signs, n.id)), n.member...)...)
			check(side.kind+"+jwt", whole, side.verify([]byte(token(side.kind+"+jwt", whole))))
			check(side.kind+"+sd-jwt", whole, side.verify([]byte(token(side.kind+"+sd-jwt", whole)+"~")))
			check(side.kind+"+cose", whole, side.verifyCOSE(coseSign1(side.kind, whole)))
			if n.member != nil {
				salted, err := json.Marshal([]interface{}{"c2FsdHNhbHRzYWx0c2FsdA", n.member[0], n.member[1]})
				if err != nil {
					t.Fatal(err)
				}
				disclosure := b64(salted)
				digest := sha256.Sum256([]byte(disclosure))
				signed := object(t, append(base(v2, undefinedTerms), side.party, signs, "_sd_alg", "sha-256", "_sd", []string{b64(digest[:])})...)
				check(side.kind+"+sd-jwt, disclosed", whole, side.verify([]byte(token(side.kind+"+sd-jwt", signed)+"~"+disclosure+"~")))
			}

			// A 1.1 JWT has the document in vc or vp, and the variant in it or beside it.
			inner := append(base(v1), side.party, byParty(signsK1, n.id))
			if side.kind == "vc" {
				inner = append(inner, "issuanceDate", "2024-01-01T00:00:00Z")
			}
			claims := object(t, append([]interface{}{"iss", signsK1, "nbf", 1704067200, side.kind, object(t, inner...)}, n.member...)...)
			signed := func(claims json.RawMessage) (map[string]interface{}, string) {
				var m map[string]interface{}
				if err := json.Unmarshal(claims, &m); err != nil {
					t.Fatal(err)
				}
				return m, k1.sign(t, m)
			}
			read, compact := signed(claims)
			check(side.kind+" 1.1 JWT", claims, side.verifyK1([]byte(compact)))
			if n.id != "" {
				beside := object(t, "iss", signsK1, "nbf", 1704067200, side.kind, object(t, append(inner, side.party, signsK1)...), side.party, byParty(signsK1, n.id))
				_, compact := signed(beside)
				check(side.kind+" 1.1 JWT, beside", beside, side.verifyK1([]byte(compact)))
			}
			if n.name == side.variant {
				nested := object(t, "iss", signsK1, "nbf", 1704067200, side.kind, object(t, append(inner, n.member...)...))
				_, compact := signed(nested)
				check(side.kind+" 1.1 JWT, nested", nested, side.verifyK1([]byte(compact)))
			}

			// JwtProof2020 carries that JWT beside the object did-jwt-vc decodes from
			// it, whose issuer it writes from iss. TestVerify_JwtProof2020RefusesASecondNameForItsSigner
			// has the presentation, which must carry a credential.
			if side.kind == "vp" || n.id != "" {
				continue
			}
			decoded, err := didjwtvc.DecodeCredential(read)
			if err != nil {
				t.Fatal(err)
			}
			body := []interface{}{"proof", map[string]interface{}{"type": "JwtProof2020", "jwt": compact}}
			for k, v := range decoded.Form {
				if n.member == nil || k != n.member[0] {
					body = append(body, k, v)
				}
			}
			whole = object(t, append(body, n.member...)...)
			check(side.kind+" JwtProof2020", whole, side.verifyK1(whole))
		}
	}
}

// The same in the JOSE header, whose kid, and on some formats iss, name the signer.
func TestVerify_RefusesASecondNameForTheSignerInTheHeader(t *testing.T) {
	const signs, victim = "did:example:header-signer", "did:example:header-victim"
	const v1, v2 = "https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2"
	key, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewDefaultProvider(hex.EncodeToString(ethcrypto.FromECDSA(key)))
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(signs,
		vmpkg.NewSecp256k1VM(signs, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&key.PublicKey)))))
	verifyVC := func(b []byte) error {
		_, err := vc.ParseCredential(b, vc.WithResolver(resolver), vc.WithVerifyProof())
		return err
	}
	verifyVP := func(b []byte) error {
		_, err := vp.ParsePresentation(b, vp.WithResolver(resolver), vp.WithVerifyProof())
		return err
	}
	subject := map[string]interface{}{"id": "did:example:subject"}
	credential := map[string]interface{}{"@context": []string{v2}, "type": []string{"VerifiableCredential"}, "issuer": signs, "credentialSubject": subject}
	presentation := map[string]interface{}{"@context": []string{v2}, "type": []string{"VerifiablePresentation"}, "holder": signs}
	oldVC := map[string]interface{}{"iss": signs, "nbf": float64(1704067200), "vc": map[string]interface{}{
		"@context": []interface{}{v1}, "type": []interface{}{"VerifiableCredential"}, "credentialSubject": subject}}
	oldVP := map[string]interface{}{"iss": signs, "vp": map[string]interface{}{"@context": []string{v1}, "type": []string{"VerifiablePresentation"}}}
	same := func(token string) []byte { return []byte(token) }
	sd := func(token string) []byte { return []byte(token + "~") }

	for _, f := range []struct {
		name, typ string
		claims    map[string]interface{}
		document  func(token string) []byte
		verify    func([]byte) error
	}{
		{"vc+jwt", "vc+jwt", credential, same, verifyVC},
		{"vc+sd-jwt", "vc+sd-jwt", credential, sd, verifyVC},
		{"vp+jwt", "vp+jwt", presentation, same, verifyVP},
		{"vp+sd-jwt", "vp+sd-jwt", presentation, sd, verifyVP},
		{"vp+jwt without a holder", "vp+jwt", map[string]interface{}{"@context": []string{v2}, "type": []string{"VerifiablePresentation"}}, same, verifyVP},
		{"vc 1.1 JWT", "JWT", oldVC, same, verifyVC},
		{"vp 1.1 JWT", "JWT", oldVP, same, verifyVP},
		{"JwtProof2020", "JWT", oldVC, func(token string) []byte {
			decoded, err := didjwtvc.DecodeCredential(oldVC)
			if err != nil {
				t.Fatal(err)
			}
			doc := maps.Clone(decoded.Form)
			doc["proof"] = map[string]interface{}{"type": "JwtProof2020", "jwt": token}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}, verifyVC},
	} {
		for _, variant := range []string{"", "Iss", "Kid"} {
			members := []interface{}{"alg", "ES256K", "typ", f.typ, "kid", signs + "#key-1"}
			if variant != "" {
				members = append(members, variant, victim+"#key-1")
			}
			body, err := json.Marshal(f.claims)
			if err != nil {
				t.Fatal(err)
			}
			b64 := base64.RawURLEncoding.EncodeToString
			input := b64(object(t, members...)) + "." + b64(body)
			sig, err := jwt.NewJWTSigner(prov).SignString(input)
			if err != nil {
				t.Fatal(err)
			}
			err = f.verify(f.document(input + "." + sig))
			if variant == "" {
				if err != nil {
					t.Errorf("%s: %v", f.name, err)
				}
				continue
			}
			if !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), `header carries "`+variant+`"`) {
				t.Errorf("%s, %s: err = %v, want it refused", f.name, variant, err)
			}
		}
	}
}
