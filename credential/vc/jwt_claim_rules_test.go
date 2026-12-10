package vc_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	jwtpkg "github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	josejwt "github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// signWithHeader signs payload under header as given, so a test can set typ
// to any value or leave it out.
func (s audSigner) signWithHeader(t *testing.T, header, payload map[string]interface{}) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(b)
	sig, err := jwtpkg.NewJWTSigner(s.prov).SignString(input)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return input + "." + sig
}

func vc11Payload(did string) map[string]interface{} {
	return map[string]interface{}{
		"iss": did,
		"vc": map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":              []interface{}{"VerifiableCredential"},
			"issuer":            did,
			"issuanceDate":      time.Now().Add(-time.Hour).Format(time.RFC3339),
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		},
	}
}

// VCDM 1.1 §6.3.1: "typ, if present, MUST be set to JWT", compared as a media
// type (RFC 7515 §4.1.9), so case and an "application/" prefix do not matter.
func TestParseJWTCredential_Typ(t *testing.T) {
	s := newAudSigner(t, "did:example:vc11-typ")
	absent := &struct{}{}
	for _, tc := range []struct {
		typ    interface{}
		accept bool
	}{
		{absent, true},
		{"JWT", true},
		{"jwt", true},
		{"application/jwt", true},
		{"at+jwt", false},
		{"vp+jwt", false},
		{"vc+jwt", false},
		{"", false},
		{7, false},
	} {
		header := map[string]interface{}{"alg": "ES256", "kid": s.kid}
		name := "absent"
		if tc.typ != absent {
			header["typ"] = tc.typ
			b, _ := json.Marshal(tc.typ)
			name = string(b)
		}
		t.Run(name, func(t *testing.T) {
			_, err := vc.ParseJWTCredential(s.signWithHeader(t, header, vc11Payload(s.did)))
			if tc.accept {
				if err != nil {
					t.Fatalf("Parse = %v, want accepted", err)
				}
				return
			}
			if !errors.Is(err, jws.ErrUnsupportedHeader) {
				t.Fatalf("Parse = %v, want %v", err, jws.ErrUnsupportedHeader)
			}
			if !strings.Contains(err.Error(), "typ "+name+" ") || strings.Contains(err.Error(), "§") {
				t.Fatalf("Parse = %v, want it to show typ %s and cite no standard", err, name)
			}
		})
	}
}

// RFC 7519 §4.1.1 makes iss a StringOrURI naming the signer. A present iss
// that names no one is malformed, not absent: read as absent it would hand the
// signer's identity to the body alone.
func TestVerify_IssMustBeANonEmptyString(t *testing.T) {
	s := newAudSigner(t, "did:example:iss-type")
	routes := []struct {
		name  string
		parse func(t *testing.T, iss interface{}) (vc.Credential, error)
	}{
		{"vc+jwt", func(t *testing.T, iss interface{}) (vc.Credential, error) {
			return vc.ParseJOSECredential(s.jws(t, "vc+jwt", map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
				"type":              []interface{}{"VerifiableCredential"},
				"issuer":            s.did,
				"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
				"iss":               iss,
			}))
		}},
		{"VC 1.1 JWT", func(t *testing.T, iss interface{}) (vc.Credential, error) {
			p := vc11Payload(s.did)
			p["iss"] = iss
			return vc.ParseJWTCredential(s.jws(t, "JWT", p))
		}},
		{"JwtProof2020", func(t *testing.T, iss interface{}) (vc.Credential, error) {
			token, resolver := signExpiryJWT(t, map[string]interface{}{
				"iss": iss,
				"vc": map[string]interface{}{
					"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
					"type":              []interface{}{"VerifiableCredential"},
					"issuanceDate":      "2026-01-01T00:00:00Z",
					"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
				},
			})
			raw, _ := json.Marshal(map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"type":              []interface{}{"VerifiableCredential"},
				"issuanceDate":      "2026-01-01T00:00:00Z",
				"issuer":            expiryTestDID,
				"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
				"proof":             map[string]interface{}{"type": "JwtProof2020", "jwt": token, "verificationMethod": expiryTestDID + "#key-1"},
			})
			cred, err := vc.ParseCredential(raw)
			if err == nil {
				err = cred.Verify(vc.WithResolver(resolver))
			}
			return nil, err
		}},
	}
	for _, r := range routes {
		for _, iss := range []interface{}{7, "", nil, []interface{}{s.did}, map[string]interface{}{"id": s.did}} {
			b, _ := json.Marshal(iss)
			t.Run(r.name+"/"+string(b), func(t *testing.T) {
				cred, err := r.parse(t, iss)
				if err == nil && cred != nil {
					err = cred.Verify(vc.WithResolver(s.resolver))
				}
				if !errors.Is(err, jose.ErrMalformed) {
					t.Fatalf("err = %v, want %v", err, jose.ErrMalformed)
				}
			})
		}
	}
}

// vc.WithProofVerificationMethod verifies one proof, so only that proof's JWT
// claims bind the credential: an aud in a proof never verified names no one.
func TestVerify_JwtProof2020OnlyTheVerifiedProofIsHeldToAud(t *testing.T) {
	proof := func(t *testing.T, vm, aud string) (map[string]interface{}, vmpkg.ResolverProvider) {
		token, resolver := signExpiryJWT(t, map[string]interface{}{
			"iss": expiryTestDID,
			"aud": aud,
			"vc": map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"type":              []interface{}{"VerifiableCredential"},
				"issuanceDate":      "2026-01-01T00:00:00Z",
				"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
			},
		})
		return map[string]interface{}{"type": "JwtProof2020", "jwt": token, "verificationMethod": vm}, resolver
	}
	for _, tc := range []struct {
		name               string
		chosenAud, restAud string
		want               error
	}{
		{"chosen proof names the verifier, the other does not", audVerifier, "https://other.example", nil},
		{"chosen proof names another verifier", "https://other.example", audVerifier, josejwt.ErrAudience},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chosen, resolver := proof(t, expiryTestDID+"#key-1", tc.chosenAud)
			rest, _ := proof(t, expiryTestDID+"#key-2", tc.restAud)
			raw, _ := json.Marshal(map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"type":              []interface{}{"VerifiableCredential"},
				"issuanceDate":      "2026-01-01T00:00:00Z",
				"issuer":            expiryTestDID,
				"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
				"proof":             []interface{}{rest, chosen},
			})
			cred, err := vc.ParseCredential(raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			opts := append(audOpts(resolver, audVerifier), vc.WithProofVerificationMethod(expiryTestDID+"#key-1"))
			checkAudResult(t, cred.Verify(opts...), tc.want)
		})
	}
}

// WithCheckExpiration has always read the JWT's exp and nbf. Without a proof
// check, nothing else reads them, so the option alone still refuses a token
// past its exp (RFC 7519 §4.1.4).
func TestWithCheckExpirationAloneReadsTheJWTExp(t *testing.T) {
	past := time.Now().Add(-time.Hour).Unix()
	s := newAudSigner(t, "did:example:exp-option-only")
	vc11 := vc11Payload(s.did)
	vc11["exp"] = past
	jwtProofToken, _ := signExpiryJWT(t, map[string]interface{}{
		"iss": expiryTestDID, "exp": past,
		"vc": map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":              []interface{}{"VerifiableCredential"},
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		},
	})
	jwtProofDoc, _ := json.Marshal(map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            expiryTestDID,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		"proof":             map[string]interface{}{"type": "JwtProof2020", "jwt": jwtProofToken, "verificationMethod": expiryTestDID + "#key-1"},
	})
	for _, tc := range []struct {
		name  string
		parse func(opts ...vc.CredentialOpt) error
	}{
		{"VC 1.1 JWT", func(opts ...vc.CredentialOpt) error {
			_, err := vc.ParseJWTCredential(s.jws(t, "JWT", vc11), opts...)
			return err
		}},
		{"JwtProof2020", func(opts ...vc.CredentialOpt) error {
			_, err := vc.ParseCredential(jwtProofDoc, opts...)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.parse(); err != nil {
				t.Fatalf("Parse without options = %v, want accepted", err)
			}
			if err := tc.parse(vc.WithCheckExpiration()); !errors.Is(err, josejwt.ErrExpired) {
				t.Fatalf("Parse(WithCheckExpiration) = %v, want %v", err, josejwt.ErrExpired)
			}
		})
	}
}

// RFC 7519 §2, §4.1.4-§4.1.6: exp, nbf and iat are NumericDates. On a
// JwtProof2020 proof the body is compared with them before they are checked,
// so a value of the wrong type must be refused as malformed, not reported as a
// body that does not match.
func TestVerify_JwtProof2020DateClaimOfTheWrongTypeIsMalformed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		claim string
		value interface{}
	}{
		{"exp text", "exp", "x"},
		{"exp null", "exp", nil},
		{"exp past every date", "exp", 1e300},
		{"exp at the last second time.Time holds, as a float64", "exp", 9223371974719179007.0},
		{"nbf text", "nbf", "x"},
		{"iat text", "iat", "x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"type":              []interface{}{"VerifiableCredential"},
				"issuanceDate":      "2026-01-01T00:00:00Z",
				"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
			}
			token, resolver := signExpiryJWT(t, map[string]interface{}{"iss": expiryTestDID, "vc": body, tc.claim: tc.value})
			raw, _ := json.Marshal(map[string]interface{}{
				"@context":          body["@context"],
				"type":              body["type"],
				"issuer":            expiryTestDID,
				"credentialSubject": body["credentialSubject"],
				"proof":             map[string]interface{}{"type": "JwtProof2020", "jwt": token, "verificationMethod": expiryTestDID + "#key-1"},
			})
			_, err := vc.ParseCredential(raw, vc.WithVerifyProof(), vc.WithResolver(resolver))
			if !errors.Is(err, jose.ErrMalformed) {
				t.Fatalf("err = %v, want %v", err, jose.ErrMalformed)
			}
		})
	}
}

// A JWT that is not three dot-separated parts is malformed input, on the VC
// 1.1 JWT and vc+jwt routes, through ParseCredential, and in a JwtProof2020
// proof read for its exp.
func TestParse_JWTNotInThreePartsIsMalformed(t *testing.T) {
	if _, err := vc.ParseJWTCredential("a.b"); !errors.Is(err, jose.ErrMalformed) {
		t.Fatalf("ParseJWTCredential = %v, want %v", err, jose.ErrMalformed)
	}
	if _, err := vc.ParseJOSECredential("a.b"); !errors.Is(err, jose.ErrMalformed) {
		t.Fatalf("ParseJOSECredential = %v, want %v", err, jose.ErrMalformed)
	}
	for _, in := range []string{"a.b", "x.y.z.w", "not a token"} {
		if _, err := vc.ParseCredential([]byte(in)); !errors.Is(err, jose.ErrMalformed) {
			t.Fatalf("ParseCredential(%q) = %v, want %v", in, err, jose.ErrMalformed)
		}
	}
	raw, _ := json.Marshal(map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            expiryTestDID,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		"proof":             map[string]interface{}{"type": "JwtProof2020", "jwt": "a.b", "verificationMethod": expiryTestDID + "#key-1"},
	})
	if _, err := vc.ParseCredential(raw, vc.WithCheckExpiration()); !errors.Is(err, jose.ErrMalformed) {
		t.Fatalf("ParseCredential(WithCheckExpiration) = %v, want %v", err, jose.ErrMalformed)
	}
}

// A vc+jwt whose typ is absent, not a string, or names another type is
// refused as an unsupported header, as a VC 1.1 JWT with the wrong typ is.
func TestParseJOSECredential_WrongTypIsUnsupportedHeader(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"]}`))
	for name, header := range map[string]map[string]interface{}{
		"typ JWT":      {"alg": "ES256K", "typ": "JWT"},
		"typ a number": {"alg": "ES256K", "typ": 1},
		"typ absent":   {"alg": "ES256K"},
		"typ vp+jwt":   {"alg": "ES256K", "typ": "vp+jwt"},
	} {
		h, _ := json.Marshal(header)
		token := base64.RawURLEncoding.EncodeToString(h) + "." + payload + ".c2ln"
		if _, err := vc.ParseJOSECredential(token); !errors.Is(err, jws.ErrUnsupportedHeader) {
			t.Errorf("%s: ParseJOSECredential = %v, want %v", name, err, jws.ErrUnsupportedHeader)
		}
	}
}

// A VC 1.1 JWT must carry its credential in a vc object (VC Data Model 1.1
// §6.3.1); one without it is malformed.
func TestParseJWTCredential_VCClaimMissingOrNotObjectIsMalformed(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256K","typ":"JWT"}`))
	for name, payload := range map[string]string{
		"vc absent":   `{"iss":"did:example:issuer"}`,
		"vc a string": `{"iss":"did:example:issuer","vc":"x"}`,
	} {
		token := header + "." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".c2ln"
		if _, err := vc.ParseJWTCredential(token); !errors.Is(err, jose.ErrMalformed) {
			t.Errorf("%s: ParseJWTCredential = %v, want %v", name, err, jose.ErrMalformed)
		}
	}
}

// A VC 1.1 JWT is read by the rules a JwtProof2020 JWT is, since both are the
// VCDM 1.1 §6.3.1 encoding, and at parse: sub and jti are strings (RFC 7519
// §4.1.2, §4.1.7), kid is one (RFC 7515 §4.1.4), cty JWT marks a nested JWT
// (RFC 7519 §5.2), and one token is not both kinds (RFC 8725 §3.12).
func TestParseJWTCredential_HeaderAndClaimTypes(t *testing.T) {
	seg := func(v interface{}) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	for _, tc := range []struct {
		name          string
		header, claim string // the member set, in one or the other
		value         interface{}
		want          error
	}{
		{"as issued", "", "", nil, nil},
		{"sub and jti strings", "", "jti", "urn:uuid:1", nil},
		{"cty of another type", "cty", "", "json", nil},
		{"sub a number", "", "sub", 7, jose.ErrMalformed},
		{"sub null", "", "sub", nil, jose.ErrMalformed},
		{"jti an array", "", "jti", []string{"urn:uuid:1"}, jose.ErrMalformed},
		{"exp a string", "", "exp", "soon", jose.ErrMalformed},
		{"iss an object", "", "iss", map[string]string{"id": "did:example:a"}, jose.ErrMalformed},
		{"a vp and a vc claim", "", "vp", map[string]string{}, jose.ErrMalformed},
		{"kid a number", "kid", "", 1, jose.ErrMalformed},
		{"cty a number", "cty", "", 1, jose.ErrMalformed},
		{"cty JWT", "cty", "", "jwt", jws.ErrUnsupportedHeader},
	} {
		header := map[string]interface{}{"typ": "JWT", "alg": "ES256", "kid": "did:example:a#key-1"}
		claims := map[string]interface{}{"iss": "did:example:a", "sub": "did:example:b", "vc": map[string]interface{}{
			"@context": []string{"https://www.w3.org/2018/credentials/v1"}, "type": []string{"VerifiableCredential"}, "issuer": "did:example:a",
		}}
		if tc.header != "" {
			header[tc.header] = tc.value
		}
		if tc.claim != "" {
			claims[tc.claim] = tc.value
		}
		_, err := vc.ParseJWTCredential(seg(header) + "." + seg(claims) + "." + strings.Repeat("A", 86))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}
