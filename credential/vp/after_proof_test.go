package vp_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	josejwt "github.com/pilacorp/go-credential-sdk/jose/jwt"
)

const afterProofHolder = "did:example:after-proof-holder"

// expiredPresentations signs, in each form, a presentation past its dates that
// carries one credential, and returns the DID document of the credential's
// issuer. None states an exp: that one bounds the proof.
func expiredPresentations(t *testing.T, holder audKey) (map[string]vp.Presentation, *vmpkg.DIDDocument) {
	t.Helper()
	issuer := newAudKey(t, "did:example:after-proof-issuer")
	issuerKeys, resolver := vmpkg.NewStaticResolver(issuer.doc), vmpkg.NewStaticResolver(holder.doc)
	issued := joseVPCredentialContents(issuer.did)
	jwtCred, err := vc.NewJOSECredential(issued, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(issuerKeys))
	if err != nil {
		t.Fatal(err)
	}
	if err := jwtCred.AddProofByProvider(issuer.prov); err != nil {
		t.Fatal(err)
	}
	jwt11Cred, err := vc.NewJWTCredential(vc11(issued), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(issuerKeys))
	if err != nil {
		t.Fatal(err)
	}
	if err := jwt11Cred.AddProofByProvider(issuer.prov); err != nil {
		t.Fatal(err)
	}
	jwt11, err := jwt11Cred.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	contents := joseVPContents(holder.did)
	contents.ValidUntil = time.Now().Add(-time.Hour)
	contents.VerifiableCredentials = []vc.Credential{jwtCred}
	pin := []vp.PresentationOpt{vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver)}
	jsonLD, err := vp.NewJSONPresentation(contents, pin...)
	if err != nil {
		t.Fatal(err)
	}
	if err := jsonLD.AddProofByProvider(holder.prov, pin...); err != nil {
		t.Fatal(err)
	}
	vpJWT, err := vp.NewJOSEPresentation(contents, pin...)
	if err != nil {
		t.Fatal(err)
	}
	if err := vpJWT.AddProofByProvider(holder.prov); err != nil {
		t.Fatal(err)
	}
	vpCOSE, err := vp.NewCOSEPresentation(contents, pin...)
	if err != nil {
		t.Fatal(err)
	}
	if err := vpCOSE.AddProofByProvider(holder.prov); err != nil {
		t.Fatal(err)
	}
	vpJWT11, err := vp.ParseJWTPresentation(signJWT11VP(t, holder.prov, holder.did+"#key-1", map[string]interface{}{
		"iss": holder.did,
		"vp": map[string]interface{}{
			"@context":             []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":                 []interface{}{"VerifiablePresentation"},
			"holder":               holder.did,
			"expirationDate":       time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
			"verifiableCredential": []interface{}{jwt11},
		},
	}))
	if err != nil {
		t.Fatal(err)
	}
	return map[string]vp.Presentation{"JSON-LD": jsonLD, "VC 1.1 JWT": vpJWT11, "vp+jwt": vpJWT, "vp+cose": vpCOSE}, issuer.doc
}

// The dates of a presentation are the holder's word, so they are read once the
// proof holds, and after the credentials.
func TestVerify_DatesAfterTheProofAndTheCredentials(t *testing.T) {
	holder := newAudKey(t, afterProofHolder)
	presentations, issuer := expiredPresentations(t, holder)
	verify := func(pres vp.Presentation, docs ...*vmpkg.DIDDocument) error {
		return pres.Verify(vp.WithResolver(vmpkg.NewStaticResolver(docs...)), vp.WithCheckExpiration())
	}
	refused := map[string]string{
		"JSON-LD":    "failed to verify presentation: ",
		"VC 1.1 JWT": "failed to verify presentation: ",
		"vp+jwt":     "presentation verification failed: verify credentials: ",
		"vp+cose":    "presentation verification failed: verify credentials: ",
	}
	for name, pres := range presentations {
		t.Run(name, func(t *testing.T) {
			err := verify(pres, newAudKey(t, afterProofHolder).doc, issuer)
			if err == nil || strings.Contains(err.Error(), "expired") {
				t.Errorf("another key: err = %v, want the proof's error", err)
			}
			if err := verify(pres, holder.doc); !errors.Is(err, vmpkg.ErrDIDNotFound) || !strings.HasPrefix(err.Error(), refused[name]) {
				t.Errorf("credential refused: err = %v, want %q and its issuer's DID not found", err, refused[name])
			}
			assertErrContains(t, verify(pres, holder.doc, issuer), "failed to check expiration: presentation is expired")
		})
	}
}

// NewJWTPresentation writes ValidUntil as exp and ValidFrom as nbf, which bound
// the proof (RFC 7519 §4.1.4, §4.1.5).
func TestVerify_JWT11BuiltOutsideItsDatesFailsInTheProof(t *testing.T) {
	resolver, prov := joseVPFixture(t, afterProofHolder)
	for name, tc := range map[string]struct {
		from, until time.Duration
		want        error
	}{
		"expired":       {from: -2 * time.Hour, until: -time.Hour, want: josejwt.ErrExpired},
		"not valid yet": {from: time.Hour, until: 2 * time.Hour, want: josejwt.ErrNotYetValid},
	} {
		t.Run(name, func(t *testing.T) {
			contents := vp11(joseVPContents(afterProofHolder))
			contents.ValidFrom, contents.ValidUntil = time.Now().Add(tc.from), time.Now().Add(tc.until)
			pres, err := vp.NewJWTPresentation(contents, vp.WithResolver(resolver))
			if err != nil {
				t.Fatal(err)
			}
			if err := pres.AddProofByProvider(prov); err != nil {
				t.Fatal(err)
			}
			if err := pres.Verify(vp.WithResolver(resolver), vp.WithCheckExpiration()); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// Without a proof check the credentials are still read before the dates, and a
// presentation refused for either is not signed.
func TestJWT11Presentation_CredentialsBeforeDatesWithoutAProofCheck(t *testing.T) {
	holder := newAudKey(t, afterProofHolder)
	presentations, _ := expiredPresentations(t, holder)
	pres := presentations["VC 1.1 JWT"].(*vp.JWTPresentation)
	opts := []vp.PresentationOpt{vp.WithResolver(vmpkg.NewStaticResolver(holder.doc)), vp.WithCheckExpiration(), vp.WithVCValidation()}
	if _, err := vp.ParseJWTPresentation(mustSerializeString(t, pres), opts...); !errors.Is(err, vmpkg.ErrDIDNotFound) {
		t.Errorf("parse: err = %v, want the credential issuer's DID not found", err)
	}
	counted := &vpCountingSigner{}
	if err := pres.AddProofByProvider(counted, append(opts, vp.WithReplaceProof())...); !errors.Is(err, vmpkg.ErrDIDNotFound) || counted.calls != 0 {
		t.Errorf("sign: err = %v after %d signatures, want the credential issuer's DID not found and none", err, counted.calls)
	}
}

// Without a proof check WithCheckExpiration reads the JWT's exp itself, with the
// caller's leeway.
func TestParse_JWT11ExpWithinLeewayWithoutAProofCheck(t *testing.T) {
	holder := newAudKey(t, afterProofHolder)
	token := signJWT11VP(t, holder.prov, holder.did+"#key-1", map[string]interface{}{
		"iss": holder.did,
		"exp": time.Now().Add(-time.Minute).Unix(),
		"vp": map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":     []interface{}{"VerifiablePresentation"},
		},
	})
	if _, err := vp.ParseJWTPresentation(token, vp.WithCheckExpiration(), vp.WithLeeway(5*time.Minute)); err != nil {
		t.Errorf("within the leeway: %v", err)
	}
	if _, err := vp.ParseJWTPresentation(token, vp.WithCheckExpiration()); !errors.Is(err, josejwt.ErrExpired) {
		t.Errorf("no leeway: err = %v, want %v", err, josejwt.ErrExpired)
	}
}

// Without a proof check, WithCheckExpiration reads exp and nbf from the JWT of
// a JwtProof2020 proof, with the caller's leeway, and only from the proof the
// caller names, when it names one.
func TestParse_JwtProof2020TimesWithoutAProofCheck(t *testing.T) {
	segment := func(v map[string]interface{}) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	proof := func(vm, claim string, fromNow time.Duration) interface{} {
		return map[string]interface{}{
			"type":               "JwtProof2020",
			"verificationMethod": vm,
			"jwt": segment(map[string]interface{}{"alg": "ES256K", "typ": "JWT"}) + "." +
				segment(map[string]interface{}{claim: time.Now().Add(fromNow).Unix()}) + ".c2ln",
		}
	}
	const valid, refused = "did:example:signer#valid", "did:example:signer#refused"
	aMinuteAgo := proof(refused, "exp", -time.Minute)
	both := []interface{}{proof(valid, "exp", time.Hour), aMinuteAgo}
	for name, tc := range map[string]struct {
		proof interface{}
		opts  []vp.PresentationOpt
		want  error
	}{
		"expired":                   {aMinuteAgo, nil, josejwt.ErrExpired},
		"expired within the leeway": {aMinuteAgo, []vp.PresentationOpt{vp.WithLeeway(5 * time.Minute)}, nil},
		"not yet valid":             {proof(refused, "nbf", time.Minute), nil, josejwt.ErrNotYetValid},
		"one of two expired":        {both, nil, josejwt.ErrExpired},
		"the valid one named":       {both, []vp.PresentationOpt{vp.WithProofVerificationMethod(valid)}, nil},
		"the expired one named":     {both, []vp.PresentationOpt{vp.WithProofVerificationMethod(refused)}, josejwt.ErrExpired},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]interface{}{
				"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"type":     []interface{}{"VerifiablePresentation"},
				"holder":   "did:example:signer",
				"proof":    tc.proof,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := vp.ParseJSONPresentation(raw, append(tc.opts, vp.WithCheckExpiration())...); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			// A mistyped method must not leave the dates unread.
			_, err = vp.ParseJSONPresentation(raw, vp.WithCheckExpiration(), vp.WithProofVerificationMethod("did:example:signer#none"))
			if err == nil || !strings.Contains(err.Error(), `no proof found for verification method "did:example:signer#none"`) {
				t.Errorf("a method no proof names: err = %v, want it named", err)
			}
		})
	}
}

// A proof that cannot be read holds no exp to check, so it is refused and not
// taken for one without dates.
func TestParse_UnreadableProofRefusedWithCheckExpiration(t *testing.T) {
	raw := []byte(`{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiablePresentation"],"proof":5}`)
	if _, err := vp.ParseJSONPresentation(raw, vp.WithCheckExpiration()); err == nil || !strings.Contains(err.Error(), "invalid proof format") {
		t.Fatalf("err = %v, want the proof's format refused", err)
	}
}
