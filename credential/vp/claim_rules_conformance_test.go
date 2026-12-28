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
	"github.com/pilacorp/go-credential-sdk/credential/common/crypto"
	jwtpkg "github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
	josejwt "github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// Every route that verifies JWT or CWT claims applies the same claim rules:
// aud (RFC 7519 §4.1.3, DI 1.0 §4.4 for a VP), exp and nbf (§4.1.4, §4.1.5), and
// claim types (§2 NumericDate, §4.1.1 iss). The rules have one owner
// (jose/jwt), but each route picks the claims, the expected audience and the
// leeway it passes in. This test runs one table of claim classes through every
// route, so a route that skips a check or passes other arguments fails here.

const confAud = "https://verifier.example"

// confResult is what a class must give on a route: ok, or an error matching
// every sentinel in is.
type confResult struct {
	ok bool
	is []error
}

var confOK = confResult{ok: true}

func confErr(is ...error) confResult { return confResult{is: is} }

type confClass struct {
	name string
	mut  func(claims map[string]interface{})
	// noExpected verifies without an expected audience or domain.
	noExpected bool
	leeway     time.Duration
	// jsonOnly: the class needs a JSON value COSE's CWT Claims cannot carry
	// (a string date, a number aud), so the COSE routes skip it.
	jsonOnly bool
	vcWant   confResult
	vpWant   confResult
	// parseOnly parses with WithCheckExpiration and no proof check; the
	// document's dates are valid, the JWT or CWT exp is past. Only routes whose
	// exp is the document's expirationDate (VC 1.1, VCDM 1.1 §6.3.1) read it;
	// on vc+jwt, vp+jwt and COSE it is the signature's (VC-JOSE-COSE §3.3.3,
	// and the non-normative §3.1.3 for JOSE) and is left to the proof check.
	parseOnly bool
}

func confClasses() []confClass {
	now := time.Now().Unix()
	set := func(k string, v interface{}) func(map[string]interface{}) {
		return func(m map[string]interface{}) { m[k] = v }
	}
	del := func(k string) func(map[string]interface{}) {
		return func(m map[string]interface{}) { delete(m, k) }
	}
	audMiss := confErr(josejwt.ErrAudience)
	vpAudMiss := confErr(josejwt.ErrAudience, vp.ErrDomainMismatch)
	malformed := confErr(jose.ErrMalformed)
	return []confClass{
		{name: "valid", vcWant: confOK, vpWant: confOK},
		// A credential may leave aud out; a presentation must name a verifier
		// that names itself.
		{name: "aud absent", mut: del("aud"), vcWant: confOK, vpWant: vpAudMiss},
		{name: "aud other", mut: set("aud", "https://other.example"), vcWant: audMiss, vpWant: vpAudMiss},
		{name: "aud []", mut: set("aud", []interface{}{}), vcWant: audMiss, vpWant: vpAudMiss},
		{name: "aud [other, verifier]", mut: set("aud", []interface{}{"https://other.example", confAud}), vcWant: confOK, vpWant: confOK},
		{name: "aud number", mut: set("aud", 7.0), jsonOnly: true, vcWant: malformed, vpWant: malformed},
		{name: "aud [verifier, 7]", mut: set("aud", []interface{}{confAud, 7.0}), jsonOnly: true, vcWant: malformed, vpWant: malformed},
		{name: "aud present, no expected audience", noExpected: true,
			vcWant: audMiss, vpWant: confErr(vp.ErrAudienceUnbound)},
		{name: "aud absent, no expected audience", mut: del("aud"), noExpected: true,
			vcWant: confOK, vpWant: confOK},
		// The type is checked before the rule, whether or not the verifier
		// names itself.
		{name: "aud number, no expected audience", mut: set("aud", 7.0), noExpected: true, jsonOnly: true,
			vcWant: malformed, vpWant: malformed},
		{name: "exp past", mut: set("exp", now-3600), vcWant: confErr(josejwt.ErrExpired), vpWant: confErr(josejwt.ErrExpired)},
		{name: "exp past within leeway", mut: set("exp", now-3600), leeway: 2 * time.Hour, vcWant: confOK, vpWant: confOK},
		{name: "nbf future", mut: set("nbf", now+3600), vcWant: confErr(josejwt.ErrNotYetValid), vpWant: confErr(josejwt.ErrNotYetValid)},
		{name: "iat future", mut: set("iat", now+3600), vcWant: confOK, vpWant: confOK},
		{name: "exp past and aud other", mut: func(m map[string]interface{}) { m["exp"] = now - 3600; m["aud"] = "https://other.example" },
			vcWant: confErr(josejwt.ErrExpired), vpWant: confErr(josejwt.ErrExpired)},
		{name: "exp string", mut: set("exp", "soon"), jsonOnly: true, vcWant: malformed, vpWant: malformed},
		{name: "exp null", mut: set("exp", nil), jsonOnly: true, vcWant: malformed, vpWant: malformed},
		{name: "exp 1e300", mut: set("exp", 1e300), jsonOnly: true, vcWant: malformed, vpWant: malformed},
		{name: "nbf string", mut: set("nbf", "x"), jsonOnly: true, vcWant: malformed, vpWant: malformed},
		{name: "iat string", mut: set("iat", "x"), jsonOnly: true, vcWant: malformed, vpWant: malformed},
		{name: "iss number", mut: set("iss", 7.0), jsonOnly: true, vcWant: malformed, vpWant: malformed},
		// VC-JOSE-COSE §4.1.2: iss must match the issuer. The SDK holds a
		// presentation's iss to its holder the same way.
		{name: "iss other DID", mut: set("iss", "did:example:someone-else"), vcWant: malformed, vpWant: malformed},
		{name: "parse only, WithCheckExpiration, exp past", mut: set("exp", now-3600), parseOnly: true},
	}
}

// confRoute builds a message for the claims a class produced, then parses and
// verifies it, returning the first error.
type confRoute struct {
	name string
	vp   bool
	cose bool
	// docDates: the route's exp and nbf are the document's dates (VC 1.1).
	docDates bool
	// bodyBound: the JWT is a proof on a body (JwtProof2020), so a claim that
	// differs from the body is a binding failure.
	bodyBound bool
	check     func(t *testing.T, claims map[string]interface{}, c confClass) error
}

func TestClaimRulesAcrossRoutes(t *testing.T) {
	routes := confRoutes(t)
	for _, c := range confClasses() {
		for _, r := range routes {
			if c.jsonOnly && r.cose {
				continue
			}
			t.Run(r.name+"/"+c.name, func(t *testing.T) {
				want := c.vcWant
				if r.vp {
					want = c.vpWant
				}
				if c.name == "iss other DID" && r.bodyBound {
					want = confErr(crypto.ErrJwtProofBinding)
				}
				if c.parseOnly {
					want = confOK
					if r.docDates {
						want = confErr(josejwt.ErrExpired)
					}
				}
				claims := map[string]interface{}{"aud": confAud, "iat": time.Now().Unix()}
				if c.mut != nil {
					c.mut(claims)
				}
				err := r.check(t, claims, c)
				switch {
				case want.ok:
					if err != nil {
						t.Fatalf("want accepted, got %v", err)
					}
				default:
					if err == nil {
						t.Fatalf("want %v, got accepted", want.is)
					}
					for _, s := range want.is {
						if !errors.Is(err, s) {
							t.Fatalf("want errors.Is %v, got %v", s, err)
						}
					}
				}
			})
		}
	}
}

func confVCOpts(resolver vmpkg.ResolverProvider, c confClass) []vc.CredentialOpt {
	opts := []vc.CredentialOpt{vc.WithResolver(resolver)}
	if !c.noExpected {
		opts = append(opts, vc.WithExpectedAudience(confAud))
	}
	if c.leeway != 0 {
		opts = append(opts, vc.WithLeeway(c.leeway))
	}
	return opts
}

func confVCParse(c confClass) []vc.CredentialOpt {
	if c.parseOnly {
		return []vc.CredentialOpt{vc.WithCheckExpiration()}
	}
	return nil
}

func confVPParse(c confClass) []vp.PresentationOpt {
	if c.parseOnly {
		return []vp.PresentationOpt{vp.WithCheckExpiration()}
	}
	return nil
}

func confVPOpts(resolver vmpkg.ResolverProvider, c confClass) []vp.PresentationOpt {
	opts := []vp.PresentationOpt{vp.WithResolver(resolver)}
	if !c.noExpected {
		opts = append(opts, vp.WithExpectedDomain(confAud))
	}
	if c.leeway != 0 {
		opts = append(opts, vp.WithLeeway(c.leeway))
	}
	return opts
}

func confSignJWS(t *testing.T, k audKey, typ string, claims map[string]interface{}) string {
	t.Helper()
	h, _ := json.Marshal(map[string]interface{}{"alg": "ES256", "typ": typ, "kid": k.did + "#key-1"})
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(body)
	sig, err := jwtpkg.NewJWTSigner(k.prov).SignString(input)
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + sig
}

// confK1 is the secp256k1 key JwtProof2020 needs (ES256K only).
type confK1 struct {
	did      string
	sign     func(t *testing.T, claims map[string]interface{}) string
	signKid  func(t *testing.T, kid string, claims map[string]interface{}) string // "" for no kid
	resolver vmpkg.ResolverProvider
}

func newConfK1(t *testing.T, did string) confK1 {
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	vm := vmpkg.NewSecp256k1VM(did, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))
	signKid := func(t *testing.T, kid string, claims map[string]interface{}) string {
		t.Helper()
		header := map[string]interface{}{"alg": "ES256K", "typ": "JWT"}
		if kid != "" {
			header["kid"] = kid
		}
		h, _ := json.Marshal(header)
		body, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(body)
		digest := sha256.Sum256([]byte(input))
		sig, err := ethcrypto.Sign(digest[:], priv)
		if err != nil {
			t.Fatal(err)
		}
		return input + "." + base64.RawURLEncoding.EncodeToString(sig[:64])
	}
	return confK1{
		did:      did,
		resolver: vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm)),
		signKid:  signKid,
		sign: func(t *testing.T, claims map[string]interface{}) string {
			t.Helper()
			return signKid(t, did+"#key-1", claims)
		},
	}
}

// confMirrorDates writes the document dates a JwtProof2020 body must carry to
// match its JWT (VCDM 1.1 §6.3.1: issuanceDate from nbf, expirationDate from
// exp), so the binding check does not refuse first and hide the claim rule.
func confMirrorDates(claims, doc map[string]interface{}) {
	issued, stated := doc["issuanceDate"]
	delete(doc, "issuanceDate")
	for member, claim := range map[string]string{"issuanceDate": "nbf", "expirationDate": "exp"} {
		if n, ok := claims[claim].(int64); ok {
			doc[member] = time.Unix(n, 0).UTC().Format(time.RFC3339)
		}
	}
	// A credential owes an issuanceDate (VCDM 1.1 §4.6): without nbf, the
	// JWT's vc claim states the document's own.
	if _, fromNbf := doc["issuanceDate"]; !fromNbf && stated {
		if body, ok := claims["vc"].(map[string]interface{}); ok {
			body["issuanceDate"], doc["issuanceDate"] = issued, issued
		}
	}
}

// confCWTClaims carries the class's claims into the CWT Claims header.
func confCWTClaims(t *testing.T, claims map[string]interface{}) *cose.CWTClaims {
	t.Helper()
	cl := &cose.CWTClaims{}
	for k, v := range claims {
		switch k {
		case "aud":
			cl.HasAud = true
			switch a := v.(type) {
			case string:
				cl.Aud = []string{a}
			case []interface{}:
				for _, e := range a {
					cl.Aud = append(cl.Aud, e.(string))
				}
			}
		case "iss":
			cl.Iss, cl.HasIss = v.(string), true
		case "exp":
			cl.Exp = cose.IntDate(v.(int64))
		case "nbf":
			cl.Nbf = cose.IntDate(v.(int64))
		case "iat":
			cl.Iat = cose.IntDate(v.(int64))
		default:
			t.Fatalf("no CWT claim for %q", k)
		}
	}
	return cl
}

func confRoutes(t *testing.T) []confRoute {
	issuer := newAudKey(t, "did:example:conf-issuer")
	holder := newAudKey(t, "did:example:conf-holder")
	resolver := vmpkg.NewStaticResolver(issuer.doc, holder.doc)
	k1Issuer := newConfK1(t, "did:example:conf-k1-issuer")
	k1Holder := newConfK1(t, "did:example:conf-k1-holder")

	v11VC := func(iss string) map[string]interface{} {
		return map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":              []interface{}{"VerifiableCredential"},
			"issuer":            iss,
			"issuanceDate":      time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		}
	}
	v2VC := func() map[string]interface{} {
		return map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":              []interface{}{"VerifiableCredential"},
			"issuer":            issuer.did,
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		}
	}
	v11VP := func(h string) map[string]interface{} {
		return map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":     []interface{}{"VerifiablePresentation"},
			"holder":   h,
		}
	}
	v2VP := func() map[string]interface{} {
		return map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":     []interface{}{"VerifiablePresentation"},
			"holder":   holder.did,
		}
	}
	withIss := func(claims map[string]interface{}, did string) map[string]interface{} {
		if _, set := claims["iss"]; !set {
			claims["iss"] = did
		}
		return claims
	}
	merge := func(doc, claims map[string]interface{}) map[string]interface{} {
		for k, v := range claims {
			doc[k] = v
		}
		return doc
	}
	vc11Token := func(t *testing.T, claims map[string]interface{}) string {
		claims = withIss(claims, issuer.did)
		claims["vc"] = v11VC(issuer.did)
		return confSignJWS(t, issuer, "JWT", claims)
	}
	vp11Token := func(t *testing.T, claims map[string]interface{}) string {
		claims = withIss(claims, holder.did)
		claims["vp"] = v11VP(holder.did)
		return confSignJWS(t, holder, "JWT", claims)
	}
	vpJOSE := func(t *testing.T, typ, suffix string, claims map[string]interface{}) string {
		return confSignJWS(t, holder, typ, merge(v2VP(), withIss(claims, holder.did))) + suffix
	}

	return []confRoute{
		{name: "R1 VC 1.1 JWT", docDates: true, check: func(t *testing.T, claims map[string]interface{}, c confClass) error {
			cred, err := vc.ParseJWTCredential(vc11Token(t, claims), confVCParse(c)...)
			if err != nil || c.parseOnly {
				return err
			}
			return cred.Verify(confVCOpts(resolver, c)...)
		}},
		{name: "R10 vc dispatcher > R1", docDates: true, check: func(t *testing.T, claims map[string]interface{}, c confClass) error {
			cred, err := vc.ParseCredential([]byte(vc11Token(t, claims)), confVCParse(c)...)
			if err != nil || c.parseOnly {
				return err
			}
			return cred.Verify(confVCOpts(resolver, c)...)
		}},
		{name: "R3 vc+jwt", check: func(t *testing.T, claims map[string]interface{}, c confClass) error {
			tok := confSignJWS(t, issuer, "vc+jwt", merge(v2VC(), withIss(claims, issuer.did)))
			cred, err := vc.ParseJOSECredential(tok, confVCParse(c)...)
			if err != nil || c.parseOnly {
				return err
			}
			return cred.Verify(confVCOpts(resolver, c)...)
		}},
		{name: "R5 JwtProof2020 credential", docDates: true, bodyBound: true, check: func(t *testing.T, claims map[string]interface{}, c confClass) error {
			claims = withIss(claims, k1Issuer.did)
			claims["vc"] = map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"type":              []interface{}{"VerifiableCredential"},
				"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
			}
			doc := v11VC(k1Issuer.did)
			if !c.parseOnly {
				confMirrorDates(claims, doc)
			}
			doc["proof"] = map[string]interface{}{"type": "JwtProof2020", "jwt": k1Issuer.sign(t, claims),
				"verificationMethod": k1Issuer.did + "#key-1"}
			raw, _ := json.Marshal(doc)
			cred, err := vc.ParseCredential(raw, confVCParse(c)...)
			if err != nil || c.parseOnly {
				return err
			}
			return cred.Verify(confVCOpts(k1Issuer.resolver, c)...)
		}},
		{name: "R11 vc+cose", cose: true, check: func(t *testing.T, claims map[string]interface{}, c confClass) error {
			payload, _ := json.Marshal(v2VC())
			msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: issuer.did + "#key-1",
				Typ: "application/vc+cose", Claims: confCWTClaims(t, claims)}, payload, signP256COSE(issuer.priv))
			if err != nil {
				t.Fatal(err)
			}
			cred, err := vc.ParseCOSECredential(msg, confVCParse(c)...)
			if err != nil || c.parseOnly {
				return err
			}
			return cred.Verify(confVCOpts(resolver, c)...)
		}},
		{name: "R2 VP 1.1 JWT", vp: true, docDates: true, check: func(t *testing.T, claims map[string]interface{}, c confClass) error {
			p, err := vp.ParseJWTPresentation(vp11Token(t, claims), confVPParse(c)...)
			if err != nil || c.parseOnly {
				return err
			}
			return p.Verify(confVPOpts(resolver, c)...)
		}},
		{name: "R10 vp dispatcher > R2", vp: true, docDates: true, check: func(t *testing.T, claims map[string]interface{}, c confClass) error {
			p, err := vp.ParsePresentation([]byte(vp11Token(t, claims)), confVPParse(c)...)
			if err != nil || c.parseOnly {
				return err
			}
			return p.Verify(confVPOpts(resolver, c)...)
		}},
		{name: "R4 vp+jwt", vp: true, check: func(t *testing.T, claims map[string]interface{}, c confClass) error {
			p, err := vp.ParseJOSEPresentation(vpJOSE(t, "vp+jwt", "", claims), confVPParse(c)...)
			if err != nil || c.parseOnly {
				return err
			}
			return p.Verify(confVPOpts(resolver, c)...)
		}},
		{name: "R13 vp+sd-jwt", vp: true, check: func(t *testing.T, claims map[string]interface{}, c confClass) error {
			p, err := vp.ParseJOSEPresentation(vpJOSE(t, "vp+sd-jwt", "~", claims), confVPParse(c)...)
			if err != nil || c.parseOnly {
				return err
			}
			return p.Verify(confVPOpts(resolver, c)...)
		}},
		{name: "R10 vp dispatcher > R13", vp: true, check: func(t *testing.T, claims map[string]interface{}, c confClass) error {
			p, err := vp.ParsePresentation([]byte(vpJOSE(t, "vp+sd-jwt", "~", claims)), confVPParse(c)...)
			if err != nil || c.parseOnly {
				return err
			}
			return p.Verify(confVPOpts(resolver, c)...)
		}},
		{name: "R6 JwtProof2020 presentation", vp: true, docDates: true, bodyBound: true, check: func(t *testing.T, claims map[string]interface{}, c confClass) error {
			claims = withIss(claims, k1Holder.did)
			claims["vp"] = v11VP(k1Holder.did)
			doc := v11VP(k1Holder.did)
			if !c.parseOnly {
				confMirrorDates(claims, doc)
			}
			doc["proof"] = map[string]interface{}{"type": "JwtProof2020", "jwt": k1Holder.sign(t, claims)}
			raw, _ := json.Marshal(doc)
			if c.parseOnly {
				_, err := vp.ParseJSONPresentation(raw, confVPParse(c)...)
				return err
			}
			_, err := vp.ParseJSONPresentation(raw, append([]vp.PresentationOpt{vp.WithVerifyProof()}, confVPOpts(k1Holder.resolver, c)...)...)
			return err
		}},
		{name: "R12 vp+cose", vp: true, cose: true, check: func(t *testing.T, claims map[string]interface{}, c confClass) error {
			payload, _ := json.Marshal(v2VP())
			msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: holder.did + "#key-1",
				Typ: "application/vp+cose", Claims: confCWTClaims(t, claims)}, payload, signP256COSE(holder.priv))
			if err != nil {
				t.Fatal(err)
			}
			p, err := vp.ParseCOSEPresentation(msg, confVPParse(c)...)
			if err != nil || c.parseOnly {
				return err
			}
			return p.Verify(confVPOpts(resolver, c)...)
		}},
	}
}
