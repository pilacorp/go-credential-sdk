package vp_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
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
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// askedDIDs records the DIDs Verify looks a key up in.
type askedDIDs struct {
	vmpkg.ResolverProvider
	dids []string
}

func (r *askedDIDs) ResolveDocument(ctx context.Context, did string) (*vmpkg.DIDDocument, error) {
	r.dids = append(r.dids, did)
	return r.ResolverProvider.ResolveDocument(ctx, did)
}

// staticOf resolves the documents of every DID named.
func staticOf(t *testing.T, from map[string]vmpkg.ResolverProvider) vmpkg.ResolverProvider {
	t.Helper()
	var docs []*vmpkg.DIDDocument
	for did, r := range from {
		doc, err := r.ResolveDocument(t.Context(), did)
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, doc)
	}
	return vmpkg.NewStaticResolver(docs...)
}

func object(t *testing.T, members map[string]interface{}) []byte {
	t.Helper()
	raw, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// with is a copy of doc with more members.
func with(doc, more map[string]interface{}) map[string]interface{} {
	out := maps.Clone(doc)
	maps.Copy(out, more)
	return out
}

func verifyOf(kind string, opts ...vp.PresentationOpt) func([]byte, vmpkg.ResolverProvider) error {
	if kind == "vc" {
		return func(b []byte, r vmpkg.ResolverProvider) error {
			_, err := vc.ParseCredential(b, vc.WithResolver(r), vc.WithVerifyProof())
			return err
		}
	}
	return func(b []byte, r vmpkg.ResolverProvider) error {
		_, err := vp.ParsePresentation(b, append(opts, vp.WithResolver(r), vp.WithVerifyProof())...)
		return err
	}
}

// A name in other letters is another name: names are compared exactly (RFC 7519
// §7.3, JSON-LD 1.1 §1.7). So "Issuer" gets what "foo" gets: ignored as a claim
// not understood (VC-JOSE-COSE §5.4, RFC 7519 §4), kept as a term where a context
// defines it, and refused as an undefined term in a document that must define
// its terms (VC Data Integrity §2.4.3, VC Data Model 2.0 §5.2). It never says who
// signed.
func TestVerify_ANameInOtherLettersIsAnotherName(t *testing.T) {
	const (
		signs, signsK1, other  = "did:example:names-signer", "did:example:names-signer-k1", "did:example:names-other"
		v1, v2, undefinedTerms = "https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"
	)
	p256, prov := joseVPFixture(t, signs)
	another, _ := joseVPFixture(t, other)
	k1 := newConfK1(t, signsK1)
	resolver := staticOf(t, map[string]vmpkg.ResolverProvider{signs: p256, signsK1: k1.resolver, other: another})
	b64 := base64.RawURLEncoding.EncodeToString
	token := func(typ string, body []byte) string {
		input := b64(object(t, map[string]interface{}{"alg": "ES256", "typ": typ, "kid": signs + "#key-1"})) + "." + b64(body)
		sig, err := jwt.NewJWTSigner(prov).SignString(input)
		if err != nil {
			t.Fatal(err)
		}
		return input + "." + sig
	}

	for _, side := range []struct {
		kind, typ, party, look, purpose string
		verifyCOSE                      func([]byte, vmpkg.ResolverProvider) error
	}{
		{"vc", "VerifiableCredential", "issuer", "Issuer", "assertionMethod", func(b []byte, r vmpkg.ResolverProvider) error {
			_, err := vc.ParseCOSECredential(b, vc.WithResolver(r), vc.WithVerifyProof())
			return err
		}},
		{"vp", "VerifiablePresentation", "holder", "Holder", "authentication", func(b []byte, r vmpkg.ResolverProvider) error {
			_, err := vp.ParseCOSEPresentation(b, vp.WithResolver(r), vp.WithVerifyProof())
			return err
		}},
	} {
		upper := strings.ToUpper(side.kind)
		verify := verifyOf(side.kind, vp.WithRequireHolderMatch())
		for _, name := range []string{"foo", side.look, "ID", "Iss", upper, "Proof"} {
			// The party says named, the look-alike says looks.
			inside := name == "ID"
			party := func(named, looks string) map[string]interface{} {
				if inside {
					return map[string]interface{}{side.party: map[string]interface{}{"id": named, name: looks}}
				}
				return map[string]interface{}{side.party: named}
			}
			look := func(looks string) map[string]interface{} {
				switch name {
				case "ID":
					return nil
				case upper:
					return map[string]interface{}{name: map[string]interface{}{side.party: looks}}
				case "Proof":
					return map[string]interface{}{name: map[string]interface{}{"verificationMethod": looks + "#key-1"}}
				}
				return map[string]interface{}{name: looks}
			}
			document := func(context ...interface{}) map[string]interface{} {
				doc := map[string]interface{}{"@context": context, "type": []interface{}{side.typ}}
				if side.kind == "vc" {
					doc["credentialSubject"] = map[string]interface{}{"id": "did:example:subject"}
				}
				return doc
			}

			for _, row := range []struct {
				about    string
				context  []interface{}
				isSigner bool // the party is the signer, the look-alike another; or the other way round
			}{
				{"defined", []interface{}{v2, undefinedTerms}, true},
				{"undefined", []interface{}{v2}, true},
				{"the look-alike names the signer", []interface{}{v2, undefinedTerms}, false},
			} {
				check := func(format string, refusesUndefined bool, signer string, received []byte, verify func([]byte, vmpkg.ResolverProvider) error) {
					t.Helper()
					asked := &askedDIDs{ResolverProvider: resolver}
					err := verify(received, asked)
					switch {
					case !row.isSigner:
						if err == nil || errors.Is(err, vp.ErrNonConformingDocument) {
							t.Errorf("%s, %s, %s: err = %v, want the signer refused", format, name, row.about, err)
						}
					case row.about == "undefined" && refusesUndefined:
						if err == nil || !strings.Contains(err.Error(), "did not expand into an absolute IRI or keyword") {
							t.Errorf("%s, %s, %s: err = %v, want the term refused", format, name, row.about, err)
						}
					case err != nil:
						t.Errorf("%s, %s, %s: %v", format, name, row.about, err)
					case slices.ContainsFunc(asked.dids, func(did string) bool { return did != signer }):
						t.Errorf("%s, %s, %s: looked up %v, want %s alone", format, name, row.about, asked.dids, signer)
					}
				}
				named, looks := signs, other
				if !row.isSigner {
					named, looks = other, signs
				}
				whole := with(document(row.context...), with(party(named, looks), look(looks)))

				// Signing refuses an undefined term, so that one is added after.
				doc := jsonmap.JSONMap(whole)
				if row.about == "undefined" {
					doc = with(document(row.context...), map[string]interface{}{side.party: named})
				}
				if err := json.Unmarshal(object(t, doc), &doc); err != nil {
					t.Fatal(err)
				}
				if err := doc.AddECDSAProof(prov, signs+"#key-1", side.purpose); err != nil {
					t.Fatal(err)
				}
				check(side.kind+" JSON", true, signs, object(t, with(whole, map[string]interface{}{"proof": doc["proof"]})), verify)

				body := object(t, whole)
				check(side.kind+"+jwt", inside, signs, []byte(token(side.kind+"+jwt", body)), verify)
				check(side.kind+"+sd-jwt", inside, signs, []byte(token(side.kind+"+sd-jwt", body)+"~"), verify)
				msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, ContentType: "application/" + side.kind, Kid: signs + "#key-1",
					Typ: "application/" + side.kind + "+cose"}, body, prov.Sign)
				if err != nil {
					t.Fatal(err)
				}
				check(side.kind+"+cose", true, signs, msg, side.verifyCOSE)
				if !inside {
					salted, err := json.Marshal([]interface{}{"c2FsdHNhbHRzYWx0c2FsdA", name, look(looks)[name]})
					if err != nil {
						t.Fatal(err)
					}
					digest := sha256.Sum256([]byte(b64(salted)))
					signed := with(document(row.context...), map[string]interface{}{side.party: named, "_sd_alg": "sha-256", "_sd": []string{b64(digest[:])}})
					check(side.kind+"+sd-jwt, disclosed", false, signs, []byte(token(side.kind+"+sd-jwt", object(t, signed))+"~"+b64(salted)+"~"), verify)
				}

				// A 1.1 JWT has the document in vc or vp, and no rule on undefined terms.
				if row.about == "defined" {
					continue
				}
				named, looks = signsK1, other
				if !row.isSigner {
					named, looks = other, signsK1
				}
				inner := with(document(v1), party(named, looks))
				if side.kind == "vc" {
					inner["issuanceDate"] = "2024-01-01T00:00:00Z"
				}
				claims := map[string]interface{}{"iss": named, "nbf": 1704067200, side.kind: inner}
				check(side.kind+" 1.1 JWT, beside "+side.kind, false, signsK1, []byte(k1.sign(t, with(claims, look(looks)))), verify)
				claims[side.kind] = with(inner, look(looks))
				check(side.kind+" 1.1 JWT, in "+side.kind, false, signsK1, []byte(k1.sign(t, claims)), verify)
			}
		}
	}
}

// Alone, the look-alike does not stand in for the exact name: the document names
// no issuer or holder, as with "foo" in its place.
func TestVerify_ANameInOtherLettersAloneNamesNobody(t *testing.T) {
	const (
		signs, signsK1, other  = "did:example:alone-signer", "did:example:alone-signer-k1", "did:example:alone-other"
		v1, v2, undefinedTerms = "https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"
	)
	p256, prov := joseVPFixture(t, signs)
	k1 := newConfK1(t, signsK1)
	credential := map[string]interface{}{"@context": []interface{}{v2, undefinedTerms}, "type": []interface{}{"VerifiableCredential"},
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"}}
	presentation := map[string]interface{}{"@context": []interface{}{v2, undefinedTerms}, "type": []interface{}{"VerifiablePresentation"}}
	proved := func(doc map[string]interface{}, purpose string) []byte {
		signed := jsonmap.JSONMap(doc)
		if err := signed.AddECDSAProof(prov, signs+"#key-1", purpose); err != nil {
			t.Fatal(err)
		}
		return object(t, signed)
	}
	token := func(typ string, claims map[string]interface{}) []byte {
		b64 := base64.RawURLEncoding.EncodeToString
		input := b64(object(t, map[string]interface{}{"alg": "ES256", "typ": typ, "kid": signs + "#key-1"})) + "." + b64(object(t, claims))
		sig, err := jwt.NewJWTSigner(prov).SignString(input)
		if err != nil {
			t.Fatal(err)
		}
		return []byte(input + "." + sig)
	}

	for _, row := range []struct {
		about, look string
		document    func(name string) []byte
		resolver    vmpkg.ResolverProvider
		verify      func([]byte, vmpkg.ResolverProvider) error
		want        error // nil: accepted
	}{
		{"JSON credential", "Issuer", func(name string) []byte {
			return proved(with(credential, map[string]interface{}{name: signs}), "assertionMethod")
		}, p256, verifyOf("vc"), vc.ErrNonConformingDocument},
		// holder is optional (VC Data Model 2.0 §4.13).
		{"JSON presentation", "Holder", func(name string) []byte {
			return proved(with(presentation, map[string]interface{}{name: signs}), "authentication")
		}, p256, verifyOf("vp"), nil},
		{"JSON presentation, WithRequireHolderMatch", "Holder", func(name string) []byte {
			return proved(with(presentation, map[string]interface{}{name: signs}), "authentication")
		}, p256, verifyOf("vp", vp.WithRequireHolderMatch()), vp.ErrSignerNotHolder},
		{"issuer object", "ID", func(name string) []byte {
			return token("vc+jwt", with(credential, map[string]interface{}{"issuer": map[string]interface{}{name: signs}}))
		}, p256, verifyOf("vc"), jose.ErrMalformed},
		{"holder object", "ID", func(name string) []byte {
			return token("vp+jwt", with(presentation, map[string]interface{}{"holder": map[string]interface{}{name: signs}}))
		}, p256, verifyOf("vp"), jose.ErrMalformed},
		// Neither vp.holder nor iss: the kid says who signed. A holder beside vp
		// would be refused there.
		{"1.1 JWT, beside vp", "Holder", func(name string) []byte {
			return []byte(k1.sign(t, map[string]interface{}{name: other, "vp": map[string]interface{}{
				"@context": []interface{}{v1}, "type": []interface{}{"VerifiablePresentation"}}}))
		}, k1.resolver, verifyOf("vp"), nil},
	} {
		foo, look := row.verify(row.document("foo"), row.resolver), row.verify(row.document(row.look), row.resolver)
		if !errors.Is(foo, row.want) || !errors.Is(look, row.want) {
			t.Errorf("%s: foo: err = %v, %s: err = %v, want %v", row.about, foo, row.look, look, row.want)
		}
		// The same step refuses both.
		if got := strings.ReplaceAll(fmt.Sprint(look), `"`+row.look+`"`, `"foo"`); got != fmt.Sprint(foo) {
			t.Errorf("%s: %s: err = %v, want the one of foo: %v", row.about, row.look, look, foo)
		}
	}
}

// The same in the JOSE header, whose kid, and on some formats iss, name the
// signer: a parameter not understood is ignored (RFC 7515 §4), unless crit lists
// it (§4.1.11).
func TestVerify_AHeaderParameterInOtherLettersIsAnotherOne(t *testing.T) {
	const signs, other = "did:example:header-signer", "did:example:header-other"
	const v1, v2 = "https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2"
	key, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewDefaultProvider(hex.EncodeToString(ethcrypto.FromECDSA(key)))
	if err != nil {
		t.Fatal(err)
	}
	resolver := staticOf(t, map[string]vmpkg.ResolverProvider{
		signs: vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(signs, vmpkg.NewSecp256k1VM(signs, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&key.PublicKey))))),
		other: newConfK1(t, other).resolver,
	})
	subject := map[string]interface{}{"id": "did:example:subject"}
	credential := map[string]interface{}{"@context": []string{v2}, "type": []string{"VerifiableCredential"}, "issuer": signs, "credentialSubject": subject}
	presentation := map[string]interface{}{"@context": []string{v2}, "type": []string{"VerifiablePresentation"}, "holder": signs}
	oldVC := map[string]interface{}{"iss": signs, "nbf": float64(1704067200), "vc": map[string]interface{}{
		"@context": []interface{}{v1}, "type": []interface{}{"VerifiableCredential"}, "credentialSubject": subject}}
	oldVP := map[string]interface{}{"iss": signs, "vp": map[string]interface{}{"@context": []string{v1}, "type": []string{"VerifiablePresentation"}}}
	same := func(token string) []byte { return []byte(token) }
	sd := func(token string) []byte { return []byte(token + "~") }

	for _, f := range []struct {
		name, kind, typ string
		claims          map[string]interface{}
		document        func(token string) []byte
	}{
		{"vc+jwt", "vc", "vc+jwt", credential, same},
		{"vc+sd-jwt", "vc", "vc+sd-jwt", credential, sd},
		{"vp+jwt", "vp", "vp+jwt", presentation, same},
		{"vp+sd-jwt", "vp", "vp+sd-jwt", presentation, sd},
		{"vp+jwt without a holder", "vp", "vp+jwt", map[string]interface{}{"@context": []string{v2}, "type": []string{"VerifiablePresentation"}}, same},
		{"vc 1.1 JWT", "vc", "JWT", oldVC, same},
		{"vp 1.1 JWT", "vp", "JWT", oldVP, same},
		{"JwtProof2020", "vc", "JWT", oldVC, func(token string) []byte {
			decoded, err := didjwtvc.DecodeCredential(oldVC)
			if err != nil {
				t.Fatal(err)
			}
			return object(t, with(decoded.Form, map[string]interface{}{"proof": map[string]interface{}{"type": "JwtProof2020", "jwt": token}}))
		}},
	} {
		for _, name := range []string{"foo", "Iss", "Kid"} {
			for _, row := range []struct {
				about  string
				header map[string]interface{}
				ok     bool
			}{
				{"beside kid", map[string]interface{}{"kid": signs + "#key-1", name: other + "#key-1"}, true},
				{"the look-alike names the signer", map[string]interface{}{"kid": other + "#key-1", name: signs + "#key-1"}, false},
				// Only a JwtProof2020 may leave kid out: the keys of iss are tried.
				{"no kid", map[string]interface{}{name: other + "#key-1"}, f.name == "JwtProof2020"},
				{"no kid, the look-alike names the signer", map[string]interface{}{name: signs + "#key-1"}, f.name == "JwtProof2020"},
				{"in crit", map[string]interface{}{"kid": signs + "#key-1", name: signs + "#key-1", "crit": []string{name}}, false},
			} {
				b64 := base64.RawURLEncoding.EncodeToString
				input := b64(object(t, with(row.header, map[string]interface{}{"alg": "ES256K", "typ": f.typ}))) + "." + b64(object(t, f.claims))
				sig, err := jwt.NewJWTSigner(prov).SignString(input)
				if err != nil {
					t.Fatal(err)
				}
				asked := &askedDIDs{ResolverProvider: resolver}
				err = verifyOf(f.kind)(f.document(input+"."+sig), asked)
				if row.ok != (err == nil) {
					t.Errorf("%s, %s, %s: err = %v", f.name, name, row.about, err)
				}
				if row.ok && fmt.Sprint(slices.Compact(asked.dids)) != "["+signs+"]" {
					t.Errorf("%s, %s, %s: looked up %v, want %s alone", f.name, name, row.about, asked.dids, signs)
				}
				if row.about == "in crit" && !errors.Is(err, jws.ErrUnsupportedHeader) {
					t.Errorf("%s, %s, %s: err = %v, want ErrUnsupportedHeader", f.name, name, row.about, err)
				}
			}
		}
	}
}
