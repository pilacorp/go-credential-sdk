package vp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	jwtpkg "github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	josejwt "github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// jwtProof2020VP signs a JSON presentation with a JwtProof2020 proof whose JWT
// carries claims beside iss and vp.
func jwtProof2020VP(t *testing.T, holder string, claims map[string]interface{}) ([]byte, vmpkg.ResolverProvider) {
	t.Helper()
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holder,
		vmpkg.NewSecp256k1VM(holder, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))))
	body := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
		"type":     []interface{}{"VerifiablePresentation"},
		"holder":   holder,
	}
	payload := map[string]interface{}{"iss": holder, "vp": body}
	for k, v := range claims {
		payload[k] = v
	}
	h, _ := json.Marshal(map[string]interface{}{"alg": "ES256K", "typ": "JWT"})
	c, _ := json.Marshal(payload)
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
	return raw, resolver
}

// A presentation carrying aud is refused by a verifier that has not named
// itself, on every JWT and CWT route. With WithRequireAudience the verifier has
// said it needs the binding, so the refusal needs no network and comes before
// any DID is resolved.
func TestVerify_AudienceUnboundBeforeAnyDIDIsResolved(t *testing.T) {
	const did = "did:example:unbound"
	for _, tc := range []struct {
		name   string
		verify func(t *testing.T, r *countingResolver, opts ...vp.PresentationOpt) error
	}{
		{"VC 1.1 JWT", func(t *testing.T, r *countingResolver, opts ...vp.PresentationOpt) error {
			resolver, prov := joseVPFixture(t, did)
			r.ResolverProvider = resolver
			token := signJWT11VP(t, prov, did+"#key-1", map[string]interface{}{
				"iss": did, "aud": testVerifierAudience,
				"vp": map[string]interface{}{
					"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
					"type":     []interface{}{"VerifiablePresentation"},
					"holder":   did,
				},
			})
			p, err := vp.ParseJWTPresentation(token)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			return p.Verify(append(opts, vp.WithResolver(r))...)
		}},
		{"vp+jwt", func(t *testing.T, r *countingResolver, opts ...vp.PresentationOpt) error {
			resolver, prov := joseVPFixture(t, did)
			r.ResolverProvider = resolver
			p, err := vp.NewJOSEPresentation(vp.PresentationContents{
				Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
				Types:   []string{"VerifiablePresentation"},
				Holder:  did,
			}, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
			if err != nil {
				t.Fatalf("new: %v", err)
			}
			if err := p.AddProofByProvider(prov, vp.WithDomain(testVerifierAudience)); err != nil {
				t.Fatalf("sign: %v", err)
			}
			raw, err := p.Serialize()
			if err != nil {
				t.Fatalf("serialize: %v", err)
			}
			parsed, err := vp.ParseJOSEPresentation(raw.(string))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			return parsed.Verify(append(opts, vp.WithResolver(r))...)
		}},
		{"vp+cose", func(t *testing.T, r *countingResolver, opts ...vp.PresentationOpt) error {
			holder := newAudKey(t, did)
			r.ResolverProvider = vmpkg.NewStaticResolver(holder.doc)
			payload, _ := json.Marshal(map[string]interface{}{
				"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
				"type":     []interface{}{"VerifiablePresentation"},
				"holder":   did,
				"aud":      testVerifierAudience,
			})
			msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: did + "#key-1", Typ: "application/vp+cose",
				Claims: &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())}}, payload, signP256COSE(holder.priv))
			if err != nil {
				t.Fatal(err)
			}
			p, err := vp.ParseCOSEPresentation(msg)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			return p.Verify(append(opts, vp.WithResolver(r))...)
		}},
		{"JwtProof2020", func(t *testing.T, r *countingResolver, opts ...vp.PresentationOpt) error {
			raw, resolver := jwtProof2020VP(t, did, map[string]interface{}{"aud": testVerifierAudience})
			r.ResolverProvider = resolver
			_, err := vp.ParseJSONPresentation(raw, append(opts, vp.WithVerifyProof(), vp.WithResolver(r))...)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &countingResolver{asked: map[string]int{}}
			if err := tc.verify(t, r); !errors.Is(err, vp.ErrAudienceUnbound) {
				t.Fatalf("Verify = %v, want %v", err, vp.ErrAudienceUnbound)
			}
			r = &countingResolver{asked: map[string]int{}}
			if err := tc.verify(t, r, vp.WithRequireAudience()); !errors.Is(err, vp.ErrAudienceUnbound) {
				t.Fatalf("Verify with WithRequireAudience = %v, want %v", err, vp.ErrAudienceUnbound)
			}
			if len(r.asked) != 0 {
				t.Fatalf("resolver asked for %v before the WithRequireAudience refusal, want nothing", r.asked)
			}
		})
	}
}

// VC-JOSE-COSE §3.3.3 reads the CWT Claims header by the CWT registry, where
// aud is claim 3 (RFC 8392 §3.1.3): an aud in the header alone binds the
// presentation as one in the payload does.
func TestCOSEPresentation_HeaderOnlyAudience(t *testing.T) {
	holder := newAudKey(t, "did:example:cose-header-only")
	resolver := vmpkg.NewStaticResolver(holder.doc)
	payload, _ := json.Marshal(map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":     []interface{}{"VerifiablePresentation"},
		"holder":   holder.did,
	})
	for _, tc := range []struct {
		name string
		aud  []string
		has  bool
		want []error
	}{
		{"header aud names the verifier", []string{testVerifierAudience}, true, nil},
		{"header aud names another verifier", []string{"https://other.example"}, true, []error{vp.ErrDomainMismatch, josejwt.ErrAudience}},
		{"no aud anywhere", nil, false, []error{vp.ErrDomainMismatch, josejwt.ErrAudience}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix()), Aud: tc.aud, HasAud: tc.has}
			msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: holder.did + "#key-1", Typ: "application/vp+cose", Claims: claims}, payload, signP256COSE(holder.priv))
			if err != nil {
				t.Fatal(err)
			}
			p, err := vp.ParseCOSEPresentation(msg)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = p.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Verify = %v, want accepted", err)
				}
				return
			}
			for _, want := range tc.want {
				if !errors.Is(err, want) {
					t.Fatalf("Verify = %v, want %v", err, want)
				}
			}
		})
	}
}

// A payload aud that is neither a string nor an array of strings is a
// malformed token (RFC 7519 §4.1.3), refused as such whatever the options,
// even when the CWT Claims header aud would be judged first.
func TestCOSEPresentation_MalformedPayloadAudience(t *testing.T) {
	holder := newAudKey(t, "did:example:cose-payload-aud-number")
	resolver := vmpkg.NewStaticResolver(holder.doc)
	payload, _ := json.Marshal(map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":     []interface{}{"VerifiablePresentation"},
		"holder":   holder.did,
		"aud":      42,
	})
	claims := &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix()), Aud: []string{testVerifierAudience}, HasAud: true}
	msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: holder.did + "#key-1", Typ: "application/vp+cose", Claims: claims}, payload, signP256COSE(holder.priv))
	if err != nil {
		t.Fatal(err)
	}
	p, err := vp.ParseCOSEPresentation(msg)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for name, opts := range map[string][]vp.PresentationOpt{
		"no domain":   {vp.WithResolver(resolver)},
		"with domain": {vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)},
	} {
		t.Run(name, func(t *testing.T) {
			err := p.Verify(opts...)
			if !errors.Is(err, jose.ErrMalformed) || errors.Is(err, vp.ErrAudienceUnbound) || errors.Is(err, vp.ErrDomainMismatch) {
				t.Fatalf("Verify = %v, want jose.ErrMalformed alone", err)
			}
		})
	}
}

// VCDM 1.1 §6.3.1: "typ, if present, MUST be set to JWT", compared as a media
// type (RFC 7515 §4.1.9).
func TestParseJWTPresentation_Typ(t *testing.T) {
	const did = "did:example:vp11-typ"
	_, prov := joseVPFixture(t, did)
	payload := map[string]interface{}{
		"iss": did, "aud": testVerifierAudience,
		"vp": map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":     []interface{}{"VerifiablePresentation"},
			"holder":   did,
		},
	}
	for _, tc := range []struct {
		typ    string
		accept bool
	}{
		{"JWT", true},
		{"jwt", true},
		{"application/JWT", true},
		{"at+jwt", false},
		{"vp+jwt", false},
		{"", false},
	} {
		t.Run(tc.typ, func(t *testing.T) {
			_, err := vp.ParseJWTPresentation(signVPWithTyp(t, prov, did+"#key-1", tc.typ, payload))
			if tc.accept {
				if err != nil {
					t.Fatalf("Parse = %v, want accepted", err)
				}
				return
			}
			if !errors.Is(err, jws.ErrUnsupportedHeader) {
				t.Fatalf("Parse = %v, want %v", err, jws.ErrUnsupportedHeader)
			}
		})
	}
}

// exp binds a JwtProof2020 presentation's signature (RFC 7519 §4.1.4), so a
// plain verification refuses it once past, with no WithCheckExpiration.
func TestJwtProof2020Presentation_ExpiredOnPlainVerify(t *testing.T) {
	raw, resolver := jwtProof2020VP(t, "did:example:jwtproof-exp", map[string]interface{}{
		"aud": testVerifierAudience,
		"exp": time.Now().Add(-time.Hour).Unix(),
	})
	_, err := vp.ParseJSONPresentation(raw, vp.WithVerifyProof(), vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))
	if !errors.Is(err, josejwt.ErrExpired) {
		t.Fatalf("Parse = %v, want %v", err, josejwt.ErrExpired)
	}
}

// signVPWithTyp signs payload as signJWT11VP does, under the typ given.
func signVPWithTyp(t *testing.T, prov signer.SignerProvider, kid, typ string, payload map[string]interface{}) string {
	t.Helper()
	header, _ := json.Marshal(map[string]interface{}{"typ": typ, "alg": "ES256", "kid": kid})
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	sig, err := jwtpkg.NewJWTSigner(prov).SignString(input)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return input + "." + sig
}

// WithCheckExpiration has always read the JWT's exp and nbf. Without a proof
// check, nothing else reads them, so the option alone still refuses a token
// past its exp (RFC 7519 §4.1.4).
func TestWithCheckExpirationAloneReadsTheJWTExp(t *testing.T) {
	const did = "did:example:vp-exp-option-only"
	past := time.Now().Add(-time.Hour).Unix()
	_, prov := joseVPFixture(t, did)
	token := signJWT11VP(t, prov, did+"#key-1", map[string]interface{}{
		"iss": did, "aud": testVerifierAudience, "exp": past,
		"vp": map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":     []interface{}{"VerifiablePresentation"},
			"holder":   did,
		},
	})
	jsonDoc, _ := jwtProof2020VP(t, did, map[string]interface{}{"aud": testVerifierAudience, "exp": past})
	for _, tc := range []struct {
		name  string
		parse func(opts ...vp.PresentationOpt) error
	}{
		{"VC 1.1 JWT", func(opts ...vp.PresentationOpt) error {
			_, err := vp.ParseJWTPresentation(token, opts...)
			return err
		}},
		{"JwtProof2020", func(opts ...vp.PresentationOpt) error {
			_, err := vp.ParseJSONPresentation(jsonDoc, opts...)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.parse(); err != nil {
				t.Fatalf("Parse without options = %v, want accepted", err)
			}
			if err := tc.parse(vp.WithCheckExpiration()); !errors.Is(err, josejwt.ErrExpired) {
				t.Fatalf("Parse(WithCheckExpiration) = %v, want %v", err, josejwt.ErrExpired)
			}
		})
	}
}

// A JWT that is not three dot-separated parts is malformed input.
func TestParseJWTPresentation_NotInThreePartsIsMalformed(t *testing.T) {
	if _, err := vp.ParseJWTPresentation("a.b"); !errors.Is(err, jose.ErrMalformed) {
		t.Fatalf("ParseJWTPresentation = %v, want %v", err, jose.ErrMalformed)
	}
	for _, in := range []string{"a.b", "x.y.z.w", "not a token"} {
		if _, err := vp.ParsePresentation([]byte(in)); !errors.Is(err, jose.ErrMalformed) {
			t.Fatalf("ParsePresentation(%q) = %v, want %v", in, err, jose.ErrMalformed)
		}
	}
}

// A VC 1.1 JWT presentation must carry it in a vp object (VC Data Model 1.1
// §6.3.1); one without it is malformed.
func TestParseJWTPresentation_VPClaimMissingOrNotObjectIsMalformed(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256K","typ":"JWT"}`))
	for name, payload := range map[string]string{
		"vp absent":   `{"iss":"did:example:holder"}`,
		"vp a string": `{"iss":"did:example:holder","vp":"x"}`,
	} {
		token := header + "." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".c2ln"
		if _, err := vp.ParseJWTPresentation(token); !errors.Is(err, jose.ErrMalformed) {
			t.Errorf("%s: ParseJWTPresentation = %v, want %v", name, err, jose.ErrMalformed)
		}
	}
}

// vp.WithRequireAudience alone, at parse, checks the proof, and so refuses for
// want of WithExpectedDomain: without that proof check the option would let the
// parse succeed while appearing to bind the presentation to this verifier.
func TestParse_RequireAudienceAloneIsUnbound(t *testing.T) {
	raw := []byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiablePresentation"],"holder":"did:example:holder"}`)
	_, err := vp.ParseJSONPresentation(raw, vp.WithRequireAudience())
	if !errors.Is(err, vp.ErrAudienceUnbound) {
		t.Fatalf("ParseJSONPresentation = %v, want vp.ErrAudienceUnbound", err)
	}
}
