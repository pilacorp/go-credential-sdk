package vc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	jwtpkg "github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
	josejwt "github.com/pilacorp/go-credential-sdk/jose/jwt"
)

const audVerifier = "https://verifier.example"

// noAud marks a case whose token carries no aud claim.
var noAud = &struct{}{}

// audCases is RFC 7519 §4.1.3 on a credential: a present aud must name the
// verifier, byte for byte; without vc.WithExpectedAudience any aud is refused;
// a credential without aud is not affected.
var audCases = []struct {
	name     string
	aud      interface{}
	expected string // "" passes no WithExpectedAudience
	want     error  // nil: accepted
}{
	{"no aud, no audience given", noAud, "", nil},
	{"no aud, audience given", noAud, audVerifier, nil},
	{"aud names the verifier", audVerifier, audVerifier, nil},
	{"aud array lists the verifier", []interface{}{"https://other.example", audVerifier}, audVerifier, nil},
	{"aud names another verifier", "https://other.example", audVerifier, josejwt.ErrAudience},
	{"aud differs by case", "https://Verifier.example", audVerifier, josejwt.ErrAudience},
	{"aud empty array", []interface{}{}, audVerifier, josejwt.ErrAudience},
	{"aud present, no audience given", audVerifier, "", josejwt.ErrAudience},
	{"aud a number", 7.0, audVerifier, jose.ErrMalformed},
	{"aud array holding a number", []interface{}{audVerifier, 7.0}, audVerifier, jose.ErrMalformed},
}

func checkAudResult(t *testing.T, err, want error) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Fatalf("Verify = %v, want accepted", err)
		}
		return
	}
	if !errors.Is(err, want) {
		t.Fatalf("Verify = %v, want %v", err, want)
	}
	if want == josejwt.ErrAudience && !strings.Contains(err.Error(), "WithExpectedAudience") {
		t.Fatalf("Verify = %v, want the refusal to name WithExpectedAudience", err)
	}
}

func audOpts(resolver vmpkg.ResolverProvider, expected string) []vc.CredentialOpt {
	opts := []vc.CredentialOpt{vc.WithResolver(resolver)}
	if expected != "" {
		opts = append(opts, vc.WithExpectedAudience(expected))
	}
	return opts
}

type audSigner struct {
	did      string
	kid      string
	resolver vmpkg.ResolverProvider
	prov     signer.SignerProvider
	key      *ecdsa.PrivateKey
}

func newAudSigner(t *testing.T, did string) audSigner {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	entry := mustP256VM(t, did, "key-1", &priv.PublicKey)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}
	return audSigner{did: did, kid: entry.ID, prov: prov, key: priv,
		resolver: vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, entry))}
}

func (s audSigner) jws(t *testing.T, typ string, payload map[string]interface{}) string {
	t.Helper()
	header, _ := json.Marshal(map[string]interface{}{"typ": typ, "alg": "ES256", "kid": s.kid})
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	sig, err := jwtpkg.NewJWTSigner(s.prov).SignString(input)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return input + "." + sig
}

func TestVerify_VCJWTAudience(t *testing.T) {
	s := newAudSigner(t, "did:example:aud-vcjwt")
	for _, tc := range audCases {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
				"type":              []interface{}{"VerifiableCredential"},
				"issuer":            s.did,
				"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
				"iat":               time.Now().Unix(),
			}
			if tc.aud != noAud {
				payload["aud"] = tc.aud
			}
			cred, err := vc.ParseJOSECredential(s.jws(t, "vc+jwt", payload))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			checkAudResult(t, cred.Verify(audOpts(s.resolver, tc.expected)...), tc.want)
		})
	}
}

func TestVerify_VC11JWTAudience(t *testing.T) {
	s := newAudSigner(t, "did:example:aud-vc11")
	for _, tc := range audCases {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]interface{}{
				"iss": s.did,
				"vc": map[string]interface{}{
					"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
					"type":              []interface{}{"VerifiableCredential"},
					"issuer":            s.did,
					"issuanceDate":      time.Now().Add(-time.Hour).Format(time.RFC3339),
					"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
				},
			}
			if tc.aud != noAud {
				payload["aud"] = tc.aud
			}
			cred, err := vc.ParseJWTCredential(s.jws(t, "JWT", payload))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			checkAudResult(t, cred.Verify(audOpts(s.resolver, tc.expected)...), tc.want)
		})
	}
}

// RFC 8392 §3.1.3 gives a CWT's aud the processing rules of a JWT's, and
// VC-JOSE-COSE §3.3.3 reads the CWT Claims header by that registry. A CBOR
// aud of the wrong type is refused when the message is parsed.
func TestVerify_VCCOSEAudience(t *testing.T) {
	s := newAudSigner(t, "did:example:aud-cose")
	payload, _ := json.Marshal(map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            s.did,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
	})
	for _, tc := range audCases {
		claims := &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())}
		switch a := tc.aud.(type) {
		case string:
			claims.Aud, claims.HasAud = []string{a}, true
		case []interface{}:
			claims.HasAud = true
			for _, el := range a {
				str, ok := el.(string)
				if !ok {
					claims = nil // a CBOR aud of another type: TestParse1_CWTClaims
					break
				}
				claims.Aud = append(claims.Aud, str)
			}
		case float64:
			claims = nil
		}
		if claims == nil {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: s.kid, Typ: "application/vc+cose", Claims: claims}, payload, signP256COSE(s.key))
			if err != nil {
				t.Fatalf("sign1: %v", err)
			}
			cred, err := vc.ParseCOSECredential(msg)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			checkAudResult(t, cred.Verify(audOpts(s.resolver, tc.expected)...), tc.want)
		})
	}
}

// A JwtProof2020 proof carries a JWT, and its aud is held to the same rule.
func TestVerify_JwtProof2020CredentialAudience(t *testing.T) {
	for _, tc := range audCases {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]interface{}{
				"iss": expiryTestDID,
				"vc": map[string]interface{}{
					"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
					"type":              []interface{}{"VerifiableCredential"},
					"issuanceDate":      "2026-01-01T00:00:00Z",
					"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
				},
			}
			if tc.aud != noAud {
				claims["aud"] = tc.aud
			}
			token, resolver := signExpiryJWT(t, claims)
			raw, _ := json.Marshal(map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"type":              []interface{}{"VerifiableCredential"},
				"issuanceDate":      "2026-01-01T00:00:00Z",
				"issuer":            expiryTestDID,
				"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
				"proof":             map[string]interface{}{"type": "JwtProof2020", "jwt": token, "verificationMethod": expiryTestDID + "#key-1"},
			})
			cred, err := vc.ParseCredential(raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			checkAudResult(t, cred.Verify(audOpts(resolver, tc.expected)...), tc.want)
		})
	}
}

// vc.WithExpectedAudience alone, at parse, verifies the proof and holds aud to
// RFC 7519 §4.1.3: an aud is only trustworthy on a verified proof, so the
// option cannot be met by a parse that skips the signature.
func TestParse_ExpectedAudienceVerifiesProof(t *testing.T) {
	s := newAudSigner(t, "did:example:aud-parse")
	payload := map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            s.did,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		"iat":               time.Now().Unix(),
		"aud":               "https://other.example",
	}
	_, err := vc.ParseJOSECredential(s.jws(t, "vc+jwt", payload), vc.WithResolver(s.resolver), vc.WithExpectedAudience(audVerifier))
	checkAudResult(t, err, josejwt.ErrAudience)
}

// The proof step of a vc+sd-jwt reads aud, so a root digest the holder does
// not disclose may be that aud: RFC 9901 §9.7 has verifiers "operate as
// though security-critical claims might be selectively disclosable", and a
// credential that lacks aud while a root claim is withheld is refused rather
// than read as having none.
func TestVerify_SDJWTWithheldAudience(t *testing.T) {
	s := newAudSigner(t, "did:example:aud-sd")
	disclosure := base64.RawURLEncoding.EncodeToString([]byte(`["c2FsdHNhbHRzYWx0","aud","https://other.example"]`))
	sum := sha256.Sum256([]byte(disclosure))
	digest := base64.RawURLEncoding.EncodeToString(sum[:])
	now := time.Now()
	payload := func(extra map[string]interface{}) map[string]interface{} {
		p := map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":              []interface{}{"VerifiableCredential"},
			"issuer":            s.did,
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
			"iat":               now.Unix(),
			"nbf":               now.Add(-time.Hour).Unix(),
			"exp":               now.Add(time.Hour).Unix(),
			"_sd_alg":           "sha-256",
		}
		for k, v := range extra {
			p[k] = v
		}
		return p
	}
	for _, tc := range []struct {
		name  string
		token string
		want  string // "": accepted; else a part of the refusal
	}{
		{"no root digest, no aud", s.jws(t, "vc+sd-jwt", payload(nil)) + "~", ""},
		{"aud signed, a root digest withheld", s.jws(t, "vc+sd-jwt", payload(map[string]interface{}{"aud": audVerifier, "_sd": []interface{}{digest}})) + "~", ""},
		{"aud withheld", s.jws(t, "vc+sd-jwt", payload(map[string]interface{}{"_sd": []interface{}{digest}})) + "~", "lacks aud"},
		{"aud disclosed", s.jws(t, "vc+sd-jwt", payload(map[string]interface{}{"_sd": []interface{}{digest}})) + "~" + disclosure + "~", "selectively disclosed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cred, err := vc.ParseJOSECredential(tc.token)
			if err == nil {
				err = cred.Verify(audOpts(s.resolver, audVerifier)...)
			}
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Verify = %v, want accepted", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify = %v, want a refusal containing %q", err, tc.want)
			}
		})
	}
}
