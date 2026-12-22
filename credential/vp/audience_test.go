package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	josejwt "github.com/pilacorp/go-credential-sdk/jose/jwt"
)

type audKey struct {
	did  string
	priv *ecdsa.PrivateKey
	prov signer.SignerProvider
	doc  *vmpkg.DIDDocument
}

func newAudKey(t *testing.T, did string) audKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	return audKey{did: did, priv: priv, prov: prov,
		doc: vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &priv.PublicKey))}
}

// RFC 8392 §3.1.3 gives a CWT's aud the rule of a JWT's, and VC-JOSE-COSE
// §3.3.3 reads the CWT Claims header by that registry: an aud there must name
// the verifier too. vp.WithDomain writes aud into the payload, so a payload aud
// is held to the same rule; a verifier that names itself needs one of the two.
func TestCOSEPresentation_HeaderAudience(t *testing.T) {
	holder := newAudKey(t, "did:example:cose-header-aud")
	resolver := vmpkg.NewStaticResolver(holder.doc)
	const other = "https://other.example"
	verifier := cose.CWTClaims{Aud: []string{testVerifierAudience}, HasAud: true}
	for _, tc := range []struct {
		name       string
		claims     cose.CWTClaims
		payloadAud interface{} // nil: no aud in the payload
		want       error
	}{
		{"payload aud only", cose.CWTClaims{}, testVerifierAudience, nil},
		{"header and payload name the verifier", verifier, testVerifierAudience, nil},
		{"header aud only", verifier, nil, nil},
		{"header names another verifier", cose.CWTClaims{Aud: []string{other}, HasAud: true}, testVerifierAudience, josejwt.ErrAudience},
		{"header empty", cose.CWTClaims{HasAud: true}, testVerifierAudience, josejwt.ErrAudience},
		{"payload names another verifier, header the verifier", verifier, other, josejwt.ErrAudience},
		{"payload names another verifier, no header aud", cose.CWTClaims{}, other, josejwt.ErrAudience},
		{"no aud anywhere", cose.CWTClaims{}, nil, josejwt.ErrAudience},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]interface{}{
				"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
				"type":     []interface{}{"VerifiablePresentation"},
				"holder":   holder.did,
			}
			if tc.payloadAud != nil {
				doc["aud"] = tc.payloadAud
			}
			payload, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			claims := tc.claims
			claims.Iat = cose.IntDate(time.Now().Unix())
			msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: holder.did + "#key-1", Typ: "application/vp+cose", Claims: &claims}, payload, signP256COSE(holder.priv))
			if err != nil {
				t.Fatal(err)
			}
			pres, err := vp.ParseCOSEPresentation(msg)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = pres.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Verify = %v, want accepted", err)
				}
				return
			}
			if !errors.Is(err, tc.want) || !errors.Is(err, vp.ErrDomainMismatch) {
				t.Fatalf("Verify = %v, want %v and vp.ErrDomainMismatch", err, tc.want)
			}
		})
	}
}

// audVCJWT signs a vc+jwt by hand, so it can carry an aud the SDK never writes.
func audVCJWT(t *testing.T, issuer audKey, aud interface{}) *vc.JOSECredential {
	t.Helper()
	claims := map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            issuer.did,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		"iat":               time.Now().Unix(),
	}
	if aud != nil {
		claims["aud"] = aud
	}
	header, _ := json.Marshal(map[string]interface{}{"typ": "vc+jwt", "alg": "ES256", "kid": issuer.did + "#key-1"})
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	sig, err := jwtpkg.NewJWTSigner(issuer.prov).SignString(input)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.ParseJOSECredential(input + "." + sig)
	if err != nil {
		t.Fatalf("parse vc: %v", err)
	}
	return cred
}

// The verifier a presentation names is the verifier of every credential it
// carries, so a credential issued for another verifier is refused inside it
// (RFC 7519 §4.1.3). A vc.WithExpectedAudience the caller gives takes its place.
func TestPresentation_ForwardsVerifierToCredentials(t *testing.T) {
	issuer := newAudKey(t, "did:example:aud-issuer")
	holder := newAudKey(t, "did:example:aud-holder")
	resolver := vmpkg.NewStaticResolver(issuer.doc, holder.doc)
	for _, tc := range []struct {
		name   string
		vcAud  interface{}
		vcOpts []vc.CredentialOpt
		want   error
	}{
		{"credential without aud", nil, nil, nil},
		{"credential for this verifier", testVerifierAudience, nil, nil},
		{"credential for another verifier", "https://other.example", nil, josejwt.ErrAudience},
		{"caller names the credential's verifier", "https://other.example", []vc.CredentialOpt{vc.WithExpectedAudience("https://other.example")}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pres, err := vp.NewJOSEPresentation(vp.PresentationContents{
				Context:               []interface{}{"https://www.w3.org/ns/credentials/v2"},
				Types:                 []string{"VerifiablePresentation"},
				Holder:                holder.did,
				VerifiableCredentials: []vc.Credential{audVCJWT(t, issuer, tc.vcAud)},
			}, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
			if err != nil {
				t.Fatalf("new vp: %v", err)
			}
			if err := pres.AddProofByProvider(holder.prov, vp.WithDomain(testVerifierAudience)); err != nil {
				t.Fatalf("sign vp: %v", err)
			}
			opts := []vp.PresentationOpt{vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)}
			if tc.vcOpts != nil {
				opts = append(opts, vp.WithVCValidation(append([]vc.CredentialOpt{vc.WithResolver(resolver)}, tc.vcOpts...)...))
			}
			err = pres.Verify(opts...)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Verify = %v, want accepted", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify = %v, want %v", err, tc.want)
			}
		})
	}
}

// A holder that checks the credentials it carries (WithVCValidation) while it
// builds a presentation for a verifier checks them for that verifier: the
// domain it signs into aud is the audience of every credential it carries
// (RFC 7519 §4.1.3), so a credential issued to that verifier is accepted and
// one issued to another is refused before the holder signs.
func TestPresentation_BuildChecksCredentialsForItsDomain(t *testing.T) {
	issuer := newAudKey(t, "did:example:aud-issuer")
	holder := newAudKey(t, "did:example:aud-holder")
	resolver := vmpkg.NewStaticResolver(issuer.doc, holder.doc)
	for _, tc := range []struct {
		name  string
		vcAud interface{}
		want  error
	}{
		{"credential without aud", nil, nil},
		{"credential for the presentation's verifier", testVerifierAudience, nil},
		{"credential for another verifier", "https://other.example", josejwt.ErrAudience},
	} {
		contents := func() vp.PresentationContents {
			return vp.PresentationContents{
				Context:               []interface{}{"https://www.w3.org/ns/credentials/v2"},
				Types:                 []string{"VerifiablePresentation"},
				Holder:                holder.did,
				VerifiableCredentials: []vc.Credential{audVCJWT(t, issuer, tc.vcAud)},
			}
		}
		check := func(t *testing.T, err error) {
			t.Helper()
			if tc.want == nil {
				if err != nil {
					t.Fatalf("build = %v, want accepted", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("build = %v, want %v", err, tc.want)
			}
		}
		t.Run(tc.name+"/new", func(t *testing.T) {
			_, err := vp.NewJOSEPresentation(contents(), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver),
				vp.WithVCValidation(), vp.WithDomain(testVerifierAudience))
			check(t, err)
		})
		t.Run(tc.name+"/sign", func(t *testing.T) {
			pres, err := vp.NewJOSEPresentation(contents(), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
			if err != nil {
				t.Fatalf("new vp: %v", err)
			}
			check(t, pres.AddProofByProvider(holder.prov, vp.WithResolver(resolver), vp.WithVCValidation(), vp.WithDomain(testVerifierAudience)))
		})
	}

	// A signing call ignores WithExpectedDomain, as every verify-only option:
	// the credentials are checked for the domain it signs the presentation for.
	t.Run("signing call given WithExpectedDomain", func(t *testing.T) {
		pres, err := vp.NewJOSEPresentation(vp.PresentationContents{
			Context:               []interface{}{"https://www.w3.org/ns/credentials/v2"},
			Types:                 []string{"VerifiablePresentation"},
			Holder:                holder.did,
			VerifiableCredentials: []vc.Credential{audVCJWT(t, issuer, testVerifierAudience)},
		}, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
		if err != nil {
			t.Fatalf("new vp: %v", err)
		}
		if err := pres.AddProofByProvider(holder.prov, vp.WithResolver(resolver), vp.WithVCValidation(),
			vp.WithDomain(testVerifierAudience), vp.WithExpectedDomain("https://other.example")); err != nil {
			t.Fatalf("sign = %v, want accepted", err)
		}
	})

	// A holder that leaves a Data Integrity presentation unbound names the
	// credentials' verifier in WithVCValidation instead of with WithDomain.
	t.Run("audience named without a domain", func(t *testing.T) {
		for _, opts := range [][]vc.CredentialOpt{
			{vc.WithResolver(resolver)},
			{vc.WithResolver(resolver), vc.WithExpectedAudience(testVerifierAudience)},
		} {
			_, err := vp.NewJSONPresentation(vp.PresentationContents{
				Context:               []interface{}{"https://www.w3.org/ns/credentials/v2"},
				Types:                 []string{"VerifiablePresentation"},
				Holder:                holder.did,
				VerifiableCredentials: []vc.Credential{audVCJWT(t, issuer, testVerifierAudience)},
			}, vp.WithVCValidation(opts...))
			if named := len(opts) == 2; named && err != nil || !named && !errors.Is(err, josejwt.ErrAudience) {
				t.Fatalf("audience named = %v: err = %v", named, err)
			}
		}
	})

	// The domain counts only in the call that checks: one given when the
	// presentation was built is not read back when a later call checks, so a
	// credential that carries aud is refused there rather than checked against
	// a verifier this call never named.
	t.Run("domain given in an earlier call", func(t *testing.T) {
		pres, err := vp.NewJOSEPresentation(vp.PresentationContents{
			Context:               []interface{}{"https://www.w3.org/ns/credentials/v2"},
			Types:                 []string{"VerifiablePresentation"},
			Holder:                holder.did,
			VerifiableCredentials: []vc.Credential{audVCJWT(t, issuer, testVerifierAudience)},
		}, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
		if err != nil {
			t.Fatalf("new vp: %v", err)
		}
		err = pres.AddProofByProvider(holder.prov, vp.WithResolver(resolver), vp.WithVCValidation())
		if !errors.Is(err, josejwt.ErrAudience) {
			t.Fatalf("sign = %v, want %v", err, josejwt.ErrAudience)
		}
	})
}

// A JSON presentation secured by a JwtProof2020 proof is a JWT presentation:
// a verifier that names itself needs an aud naming it, and one that names
// nobody reads only a presentation without aud (RFC 7519 §4.1.3).
func TestJSONPresentation_JwtProof2020Audience(t *testing.T) {
	const holder = "did:example:jwtproof-aud"
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holder,
		vmpkg.NewSecp256k1VM(holder, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))))
	presentation := func(t *testing.T, aud interface{}) []byte {
		t.Helper()
		body := map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":     []interface{}{"VerifiablePresentation"},
			"holder":   holder,
		}
		claims := map[string]interface{}{"iss": holder, "vp": body, "iat": 1704067200}
		if aud != nil {
			claims["aud"] = aud
		}
		h, _ := json.Marshal(map[string]interface{}{"alg": "ES256K", "typ": "JWT"})
		c, _ := json.Marshal(claims)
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
		return raw
	}
	for _, tc := range []struct {
		name     string
		aud      interface{}
		expected string
		want     []error
	}{
		{"aud names the verifier", testVerifierAudience, testVerifierAudience, nil},
		{"verifier names nobody", testVerifierAudience, "", []error{vp.ErrAudienceUnbound}},
		{"no aud, verifier names nobody", nil, "", nil},
		{"no aud", nil, testVerifierAudience, []error{vp.ErrDomainMismatch, josejwt.ErrAudience}},
		{"aud names another verifier", "https://other.example", testVerifierAudience, []error{vp.ErrDomainMismatch, josejwt.ErrAudience}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []vp.PresentationOpt{vp.WithVerifyProof(), vp.WithResolver(resolver)}
			if tc.expected != "" {
				opts = append(opts, vp.WithExpectedDomain(tc.expected))
			}
			_, err := vp.ParseJSONPresentation(presentation(t, tc.aud), opts...)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Parse = %v, want accepted", err)
				}
				return
			}
			for _, want := range tc.want {
				if !errors.Is(err, want) {
					t.Fatalf("Parse = %v, want %v", err, want)
				}
			}
		})
	}
}
