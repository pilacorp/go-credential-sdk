package vc_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	josejwt "github.com/pilacorp/go-credential-sdk/jose/jwt"
)

const expiryTestDID = "did:example:issuer"

// signExpiryJWT signs payload as an ES256K JWT for expiryTestDID#key-1 and
// returns the token and a resolver that knows the key.
func signExpiryJWT(t *testing.T, payload map[string]interface{}) (string, verificationmethod.ResolverProvider) {
	t.Helper()
	priv, err := ethcrypto.HexToECDSA("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
	if err != nil {
		t.Fatal(err)
	}
	header, _ := json.Marshal(map[string]interface{}{"typ": "JWT", "alg": "ES256K", "kid": expiryTestDID + "#key-1"})
	body, _ := json.Marshal(payload)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(input))
	sig, err := ethcrypto.Sign(digest[:], priv)
	if err != nil {
		t.Fatal(err)
	}
	vm := verificationmethod.NewSecp256k1VM(expiryTestDID, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(expiryTestDID, vm))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig[:64]), resolver
}

// A VC-JWT in JSON form with a VC Data Model 2.0 context and a 1.1
// expirationDate, moved from exp, is refused once expired: the JWT's exp
// binds on every Verify (RFC 7519 §4.1.4), whatever the context says.
func TestJwtProof2020_ExpiredWithV2Context(t *testing.T) {
	exp := time.Now().Add(-time.Hour).Unix()
	jwt, resolver := signExpiryJWT(t, map[string]interface{}{
		"iss": expiryTestDID, "exp": exp,
		"vc": map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":              []interface{}{"VerifiableCredential"},
			"credentialSubject": map[string]interface{}{"name": "Alice"},
		},
	})
	raw, _ := json.Marshal(map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            expiryTestDID,
		"credentialSubject": map[string]interface{}{"name": "Alice"},
		"expirationDate":    time.Unix(exp, 0).UTC().Format(time.RFC3339),
		"proof":             map[string]interface{}{"type": "JwtProof2020", "jwt": jwt, "verificationMethod": expiryTestDID + "#key-1"},
	})
	c, err := vc.ParseCredential(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, opts := range [][]vc.CredentialOpt{
		{vc.WithResolver(resolver)},
		{vc.WithResolver(resolver), vc.WithCheckExpiration()},
	} {
		if err := c.Verify(opts...); !errors.Is(err, josejwt.ErrExpired) {
			t.Fatalf("err = %v, want jwt.ErrExpired", err)
		}
	}
}

// VC-JWT 1.1 moves no presentation date, so a VP-JWT in JSON form may show no
// date member at all: only its exp tells it expired.
func TestJwtProof2020_PresentationExpiredByExpClaim(t *testing.T) {
	// A proof whose type is written "Type" has no type, so it is refused as a
	// proof this presentation cannot carry and its JWT is never read.
	for typeKey, want := range map[string]error{"type": josejwt.ErrExpired, "Type": jsonmap.ErrProofPurposeMismatch} {
		t.Run(typeKey, func(t *testing.T) {
			exp := time.Now().Add(-time.Hour).Unix()
			jwt, resolver := signExpiryJWT(t, map[string]interface{}{
				"iss": expiryTestDID, "exp": exp, "aud": "https://verifier.example",
				"vp": map[string]interface{}{
					"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
					"type":     []interface{}{"VerifiablePresentation"},
				},
			})
			raw, _ := json.Marshal(map[string]interface{}{
				"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"type":     []interface{}{"VerifiablePresentation"},
				"holder":   expiryTestDID,
				"proof":    map[string]interface{}{typeKey: "JwtProof2020", "jwt": jwt, "verificationMethod": expiryTestDID + "#key-1"},
			})
			p, err := vp.ParsePresentation(raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if err := p.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain("https://verifier.example")); !errors.Is(err, want) {
				t.Fatalf("err = %v, want %v", err, want)
			}
		})
	}
}

// VCDM 1.1 issuanceDate and expirationDate are enforced whatever @context
// says: a credential that lists the 1.1 context second, or not at all, does
// not move its dates out of view. Listing both contexts redefines protected
// terms, so that document conforms to neither data model and only a verifier
// that accepts legacy documents reaches its dates.
func TestJwtProof2020_ExpirationDateWithMixedContexts(t *testing.T) {
	for _, ctx := range [][]interface{}{
		{"https://www.w3.org/2018/credentials/v1"},
		{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/2018/credentials/v1"},
	} {
		vcClaim := map[string]interface{}{
			"@context":          ctx,
			"type":              []interface{}{"VerifiableCredential"},
			"credentialSubject": map[string]interface{}{"name": "Alice"},
			"issuanceDate":      "2019-01-01T00:00:00Z",
			"expirationDate":    "2020-01-01T00:00:00Z",
		}
		jwt, resolver := signExpiryJWT(t, map[string]interface{}{"iss": expiryTestDID, "vc": vcClaim})
		body := map[string]interface{}{"issuer": expiryTestDID,
			"proof": map[string]interface{}{"type": "JwtProof2020", "jwt": jwt, "verificationMethod": expiryTestDID + "#key-1"}}
		for k, v := range vcClaim {
			body[k] = v
		}
		raw, _ := json.Marshal(body)
		c, err := vc.ParseCredential(raw)
		if err != nil {
			t.Fatalf("%v: parse: %v", ctx, err)
		}
		if err := c.Verify(vc.WithResolver(resolver)); (len(ctx) == 2) != errors.Is(err, vc.ErrNonConformingDocument) || (len(ctx) == 1 && err != nil) {
			t.Fatalf("%v: without WithLegacyDocuments: %v", ctx, err)
		}
		if err := c.Verify(vc.WithResolver(resolver), vc.WithLegacyDocuments()); err != nil {
			t.Fatalf("%v: proof refused, the test would prove nothing: %v", ctx, err)
		}
		err = c.Verify(vc.WithResolver(resolver), vc.WithLegacyDocuments(), vc.WithCheckExpiration())
		if err == nil || !strings.Contains(err.Error(), "credential is expired") {
			t.Fatalf("%v: err = %v, want the credential expired", ctx, err)
		}
	}
}

// The did-jwt-vc form keeps a falsy exp (0) as a claim and shows no date for
// it; the JWT check still refuses it, as the JWT path does.
func TestJwtProof2020_ZeroExpRefused(t *testing.T) {
	jwt, resolver := signExpiryJWT(t, map[string]interface{}{
		"iss": expiryTestDID, "exp": 0,
		"vc": map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
			"type":              []interface{}{"VerifiableCredential"},
			"credentialSubject": map[string]interface{}{"name": "Alice"},
		},
	})
	raw, _ := json.Marshal(map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            map[string]interface{}{"id": expiryTestDID},
		"credentialSubject": map[string]interface{}{"name": "Alice"},
		"exp":               0,
		"proof":             map[string]interface{}{"type": "JwtProof2020", "jwt": jwt, "verificationMethod": expiryTestDID + "#key-1"},
	})
	c, err := vc.ParseCredential(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := c.Verify(vc.WithResolver(resolver)); !errors.Is(err, josejwt.ErrExpired) {
		t.Fatalf("err = %v, want the exp claim refused with jwt.ErrExpired", err)
	}
}

// expirationDate binds to exp at the second, so it may lie later in that
// second than exp itself; the token is expired from exp on, as on the JWT path.
func TestJwtProof2020_ExpiredInsideTheClaimSecond(t *testing.T) {
	exp := time.Now().Add(-time.Hour).Unix()
	jwt, resolver := signExpiryJWT(t, map[string]interface{}{
		"iss": expiryTestDID, "exp": exp,
		"vc": map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":              []interface{}{"VerifiableCredential"},
			"credentialSubject": map[string]interface{}{"name": "Alice"},
		},
	})
	raw, _ := json.Marshal(map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            expiryTestDID,
		"credentialSubject": map[string]interface{}{"name": "Alice"},
		"validUntil":        time.Unix(exp, 900000000).UTC().Format(time.RFC3339Nano),
		"proof":             map[string]interface{}{"type": "JwtProof2020", "jwt": jwt, "verificationMethod": expiryTestDID + "#key-1"},
	})
	c, err := vc.ParseCredential(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// Seen at exp + 0.5 s: before validUntil, after exp.
	leeway := time.Since(time.Unix(exp, 500000000))
	if err := c.Verify(vc.WithResolver(resolver), vc.WithCheckExpiration(), vc.WithLeeway(leeway)); err == nil || !strings.Contains(err.Error(), "jwt: expired") {
		t.Fatalf("err = %v, want the exp claim refused", err)
	}
}

// A JwtProof2020 proof is held to CID 1.0 §3.3 as the Data Integrity and JWT
// routes are: a method whose controller is another DID does not verify.
func TestJwtProof2020_RefusesAForeignController(t *testing.T) {
	jwt, _ := signExpiryJWT(t, map[string]interface{}{
		"iss": expiryTestDID,
		"vc": map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":              []interface{}{"VerifiableCredential"},
			"credentialSubject": map[string]interface{}{"name": "Alice"},
		},
	})
	priv, err := ethcrypto.HexToECDSA("59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
	if err != nil {
		t.Fatal(err)
	}
	vm := verificationmethod.NewSecp256k1VM(expiryTestDID, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&priv.PublicKey)))
	vm.Controller = "did:example:other"
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(expiryTestDID, vm))
	raw, _ := json.Marshal(map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            expiryTestDID,
		"credentialSubject": map[string]interface{}{"name": "Alice"},
		"proof":             map[string]interface{}{"type": "JwtProof2020", "jwt": jwt, "verificationMethod": expiryTestDID + "#key-1"},
	})
	c, err := vc.ParseCredential(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := c.Verify(vc.WithResolver(resolver)); err == nil || !strings.Contains(err.Error(), "controller") {
		t.Fatalf("err = %v, want the foreign controller refused", err)
	}
}
