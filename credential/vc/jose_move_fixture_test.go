package vc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil/jwtutiltest"
)

// fixture152Keys returns fixed keys and a resolver that publishes them under
// fixture152DID, so a token signed once stays verifiable in later runs.
func fixture152Keys(t *testing.T) (*signer.DefaultProvider, *signer.P256Provider, verificationmethod.ResolverProvider) {
	t.Helper()
	secpPriv, err := ethcrypto.HexToECDSA(testIssuerPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	secp, err := signer.NewDefaultProvider(testIssuerPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), []byte("fixture-152-p256-key-scalar-0001"))
	if err != nil {
		t.Fatal(err)
	}
	p256, err := signer.NewP256Provider(p)
	if err != nil {
		t.Fatal(err)
	}
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(fixture152DID,
		verificationmethod.NewSecp256k1VM(fixture152DID, "key-1", hex.EncodeToString(ethcrypto.FromECDSAPub(&secpPriv.PublicKey))),
		mustP256VM(t, fixture152DID, "key-2", &p.PublicKey)))
	return secp, p256, resolver
}

const fixture152DID = "did:example:fixture-152"

func fixture152Contents() CredentialContents {
	return CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2"},
		ID:        "urn:uuid:fixture-152",
		Types:     []string{"VerifiableCredential"},
		Issuer:    fixture152DID,
		ValidFrom: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Subject: []Subject{{
			ID:           "did:example:subject",
			CustomFields: map[string]interface{}{"name": "Nguyen Van A", "degree": "BSc"},
		}},
	}
}

// fixture152Tokens were signed on main 6e9fde1, before VC and VP moved onto
// module jose (#152), with the keys of fixture152Keys. Each still parses,
// verifies under WithLegacyDocuments, serializes to the same bytes, and keeps
// its Hash(), the anchor key in authen-service.
//
// None conforms: jwt-es256k carries a VC 2.0 credential in a vc claim
// (VC-JOSE-COSE §1.1.2.1), and the other three use terms no context defines
// (§5.4). A Verify without the option refuses each.
var fixture152Tokens = []struct{ name, token, hash string }{
	{"jwt-es256k",
		"eyJhbGciOiJFUzI1NksiLCJraWQiOiJkaWQ6ZXhhbXBsZTpmaXh0dXJlLTE1MiNrZXktMSIsInR5cCI6IkpXVCJ9.eyJpYXQiOjE3NjcyMjU2MDAsImlzcyI6ImRpZDpleGFtcGxlOmZpeHR1cmUtMTUyIiwianRpIjoidXJuOnV1aWQ6Zml4dHVyZS0xNTIiLCJuYmYiOjE3NjcyMjU2MDAsInN1YiI6ImRpZDpleGFtcGxlOnN1YmplY3QiLCJ2YyI6eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiXSwiY3JlZGVudGlhbFN1YmplY3QiOnsiZGVncmVlIjoiQlNjIiwiaWQiOiJkaWQ6ZXhhbXBsZTpzdWJqZWN0IiwibmFtZSI6Ik5ndXllbiBWYW4gQSJ9LCJpZCI6InVybjp1dWlkOmZpeHR1cmUtMTUyIiwiaXNzdWVyIjoiZGlkOmV4YW1wbGU6Zml4dHVyZS0xNTIiLCJ0eXBlIjoiVmVyaWZpYWJsZUNyZWRlbnRpYWwiLCJ2YWxpZEZyb20iOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiJ9fQ.W5fUp-HFSki7fch-iKVjl7z9v2oLR3Z86865cIs4xS0T1CwMa6UBvVavYsbazzVnOC6PUUF4v8nySZ-R-iZL0g",
		"d4be3b7cb973873eb13a842639a7493476fb6a2574a765dcc69514e8215e37fb"},
	{"jose-es256k",
		"eyJhbGciOiJFUzI1NksiLCJraWQiOiJkaWQ6ZXhhbXBsZTpmaXh0dXJlLTE1MiNrZXktMSIsInR5cCI6InZjK2p3dCJ9.eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiXSwiY3JlZGVudGlhbFN1YmplY3QiOnsiZGVncmVlIjoiQlNjIiwiaWQiOiJkaWQ6ZXhhbXBsZTpzdWJqZWN0IiwibmFtZSI6Ik5ndXllbiBWYW4gQSJ9LCJpYXQiOjE3OTUyNTI4MTUsImlkIjoidXJuOnV1aWQ6Zml4dHVyZS0xNTIiLCJpc3N1ZXIiOiJkaWQ6ZXhhbXBsZTpmaXh0dXJlLTE1MiIsInR5cGUiOiJWZXJpZmlhYmxlQ3JlZGVudGlhbCIsInZhbGlkRnJvbSI6IjIwMjYtMDEtMDFUMDA6MDA6MDBaIn0.QMCcaz_vNehBaQNE9YNmv7zeNxa2WJVLNn1AuG6yDClZU7DOP_oAUVW2nX1xl18w7nICAHOeRxZBOu4N7gmjPA",
		"137bab8886709fe95c17696917da2c41e4cd18f24fe613ce74604766fa924780"},
	{"sdjwt-es256k",
		"eyJhbGciOiJFUzI1NksiLCJraWQiOiJkaWQ6ZXhhbXBsZTpmaXh0dXJlLTE1MiNrZXktMSIsInR5cCI6InZjK3NkLWp3dCJ9.eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiXSwiX3NkX2FsZyI6InNoYS0yNTYiLCJjcmVkZW50aWFsU3ViamVjdCI6eyJfc2QiOlsiZVhDV0l2OW9MLW9ISVVEdjVjdEZPVXB6RkFna2l4YnV5T2pxbWtkdE5lZyJdLCJkZWdyZWUiOiJCU2MiLCJpZCI6ImRpZDpleGFtcGxlOnN1YmplY3QifSwiaWF0IjoxNzk1MjUyODE1LCJpZCI6InVybjp1dWlkOmZpeHR1cmUtMTUyIiwiaXNzdWVyIjoiZGlkOmV4YW1wbGU6Zml4dHVyZS0xNTIiLCJ0eXBlIjoiVmVyaWZpYWJsZUNyZWRlbnRpYWwiLCJ2YWxpZEZyb20iOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiJ9.SKI0Vvwlh7zSbQsEajb7Leqphke1CgvUoc4F0jSmPqEsBZ5IUDgmaCcEXt5Hh0ohOYZC43lSGzMEAiFX7EvU5w~WyJHN3VjYzlRdU1nX0NqbnMzY0F5Q1pnIiwibmFtZSIsIk5ndXllbiBWYW4gQSJd~",
		"c8ba29fabeb3d387c83c1351cc78396b18f2328fcc54e367091fde51d8e9fd08"},
	{"jose-es256",
		"eyJhbGciOiJFUzI1NiIsImtpZCI6ImRpZDpleGFtcGxlOmZpeHR1cmUtMTUyI2tleS0yIiwidHlwIjoidmMrand0In0.eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiXSwiY3JlZGVudGlhbFN1YmplY3QiOnsiZGVncmVlIjoiQlNjIiwiaWQiOiJkaWQ6ZXhhbXBsZTpzdWJqZWN0IiwibmFtZSI6Ik5ndXllbiBWYW4gQSJ9LCJpYXQiOjE3OTUyNTI4MTUsImlkIjoidXJuOnV1aWQ6Zml4dHVyZS0xNTIiLCJpc3N1ZXIiOiJkaWQ6ZXhhbXBsZTpmaXh0dXJlLTE1MiIsInR5cGUiOiJWZXJpZmlhYmxlQ3JlZGVudGlhbCIsInZhbGlkRnJvbSI6IjIwMjYtMDEtMDFUMDA6MDA6MDBaIn0.esYRH5Qz3ElV0TXAVAL2ovovWbjmaZDIt8UwvJDiEelRu5eNE6m8owow2K9H8R-v3qHBO3ycTOpZxG9yqOo2fw",
		"1d9a9cc9112249713f04d60f3b6c1c274c47636d947e5244e82d7a81c4cf07ea"},
}

func TestTokensSignedBeforeJoseMove_KeepBytesAndHash(t *testing.T) {
	_, _, resolver := fixture152Keys(t)
	for _, fx := range fixture152Tokens {
		t.Run(fx.name, func(t *testing.T) {
			if _, err := ParseCredential([]byte(fx.token), WithResolver(resolver), WithVerifyProof()); !errors.Is(err, ErrNonConformingDocument) {
				t.Fatalf("verify without WithLegacyDocuments: err = %v, want %v", err, ErrNonConformingDocument)
			}
			cred, err := ParseCredential([]byte(fx.token), WithResolver(resolver), WithVerifyProof(), WithLegacyDocuments())
			if err != nil {
				t.Fatalf("parse and verify: %v", err)
			}
			s, err := cred.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			if s != fx.token {
				t.Fatalf("serialized bytes changed:\n got %v\nwant %s", s, fx.token)
			}
			h, err := cred.Hash()
			if err != nil {
				t.Fatal(err)
			}
			if h != fx.hash {
				t.Fatalf("Hash() = %s, want %s", h, fx.hash)
			}
		})
	}
}

// Issuing the same contents after the move writes main's header and payload,
// except iat, which states the build time (RFC 7519 §4.1.6), and @context:
// main put a VC 2.0 credential in the vc claim, which the builder now refuses
// (VC-JOSE-COSE §1.1.2.1), so the contents are issued under the 1.1 context.
// The signature covers that iat, so it is checked by verifying rather than by
// its bytes.
func TestIssuanceAfterJoseMove_SameButIat(t *testing.T) {
	secp, _, resolver := fixture152Keys(t)
	var want string
	for _, fx := range fixture152Tokens {
		if fx.name == "jwt-es256k" {
			want = fx.token
		}
	}
	if want == "" {
		t.Fatal("fixture jwt-es256k is missing")
	}
	if _, err := NewJWTCredential(fixture152Contents(), WithVerificationMethodKey("key-1"), WithResolver(resolver)); !errors.Is(err, ErrNonConformingDocument) {
		t.Fatalf("building main's contents as they were: err = %v, want %v", err, ErrNonConformingDocument)
	}
	parts := strings.Split(want, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	const v2, v1 = `"https://www.w3.org/ns/credentials/v2"`, `"https://www.w3.org/2018/credentials/v1"`
	if strings.Count(string(payload), v2) != 1 {
		t.Fatalf("fixture payload names the 2.0 context %d times, want once: %s", strings.Count(string(payload), v2), payload)
	}
	want = parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), v2, v1, 1)))

	buildStart := time.Now().Unix()
	c, err := NewJWTCredential(vc11(fixture152Contents()), WithVerificationMethodKey("key-1"), WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	buildEnd := time.Now().Unix()
	if err := c.AddProofByProvider(secp, WithResolver(resolver)); err != nil {
		t.Fatal(err)
	}
	got, err := c.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	jwtutiltest.SameButIAT(t, got.(string), want, buildStart, buildEnd)
	if _, err := ParseJWTCredential(got.(string), WithResolver(resolver), WithVerifyProof()); err != nil {
		t.Fatalf("verify the issued token: %v", err)
	}
}

// fixtureUntypedJWTs were signed by SDK v1.9.0 with the secp256k1 key of
// fixture152Keys: VC 1.1 JWTs whose vc claim has type "ProductCredential"
// alone, or no type at all, as releases up to v1.10.0 could write them.
// v1.8.0 to v1.15.1 verify both. Each hash is the Hash() v1.9.0 gave.
var fixtureUntypedJWTs = []struct{ name, token, hash, payloadText string }{
	{"ProductCredential",
		"eyJhbGciOiJFUzI1NksiLCJraWQiOiJkaWQ6ZXhhbXBsZTpmaXh0dXJlLTE1MiNrZXktMSIsInR5cCI6IkpXVCJ9.eyJleHAiOjIwODI3NTg0MDAsImlhdCI6MTc2NzIyNTYwMCwiaXNzIjoiZGlkOmV4YW1wbGU6Zml4dHVyZS0xNTIiLCJqdGkiOiJ1cm46dXVpZDpmaXh0dXJlLXVudHlwZWQtand0IiwibmJmIjoxNzY3MjI1NjAwLCJzdWIiOiJkaWQ6ZXhhbXBsZTpzdWJqZWN0IiwidmMiOnsiQGNvbnRleHQiOlsiaHR0cHM6Ly93d3cudzMub3JnL25zL2NyZWRlbnRpYWxzL3YyIl0sImNyZWRlbnRpYWxTdWJqZWN0Ijp7Imd0aW4iOiIwMDAwMDAwMDAwMDAwIiwiaWQiOiJkaWQ6ZXhhbXBsZTpzdWJqZWN0IiwicHJvZHVjdE5hbWUiOiJUZXN0IHByb2R1Y3QifSwiaWQiOiJ1cm46dXVpZDpmaXh0dXJlLXVudHlwZWQtand0IiwiaXNzdWVyIjoiZGlkOmV4YW1wbGU6Zml4dHVyZS0xNTIiLCJ0eXBlIjoiUHJvZHVjdENyZWRlbnRpYWwiLCJ2YWxpZEZyb20iOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiIsInZhbGlkVW50aWwiOiIyMDM2LTAxLTAxVDAwOjAwOjAwWiJ9fQ.k_R6rfJJuUR3rpv0StD1nm_vvwKYs-pDALDmh2Nxlwwh_9UVouAHRJbx-ygtG4dvNxdqeJyTkontKsisPAS1Zg",
		"cee39e0ceef9a1e1a9bcf9d91d23387dcff30058ea8d3b1f5cbd43ac93bbbecb", "Test product"},
	{"no type",
		"eyJhbGciOiJFUzI1NksiLCJraWQiOiJkaWQ6ZXhhbXBsZTpmaXh0dXJlLTE1MiNrZXktMSIsInR5cCI6IkpXVCJ9.eyJleHAiOjIwODI3NTg0MDAsImlhdCI6MTc2NzIyNTYwMCwiaXNzIjoiZGlkOmV4YW1wbGU6Zml4dHVyZS0xNTIiLCJqdGkiOiJ1cm46dXVpZDpmaXh0dXJlLW5vdHlwZSIsIm5iZiI6MTc2NzIyNTYwMCwic3ViIjoiZGlkOmV4YW1wbGU6c3ViamVjdCIsInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy9ucy9jcmVkZW50aWFscy92MiJdLCJjcmVkZW50aWFsU3ViamVjdCI6eyJndGluIjoiMDAwMDAwMDAwMDAwMCIsImlkIjoiZGlkOmV4YW1wbGU6c3ViamVjdCIsInByb2R1Y3ROYW1lIjoiVGVzdCBwcm9kdWN0In0sImlkIjoidXJuOnV1aWQ6Zml4dHVyZS1ub3R5cGUiLCJpc3N1ZXIiOiJkaWQ6ZXhhbXBsZTpmaXh0dXJlLTE1MiIsInZhbGlkRnJvbSI6IjIwMjYtMDEtMDFUMDA6MDA6MDBaIiwidmFsaWRVbnRpbCI6IjIwMzYtMDEtMDFUMDA6MDA6MDBaIn19.5tr0YP9eAdcHefbtpa7MUVNeu0Kvg9DfKtza3AXr_PkLsiURLikd_Q-z0ZB31ZA85IN5zkZ0nkfDcGw-SiYCWA",
		"b2a3fbea2c5dc456ce2d8e7f437982385b8598281686552de49145d78eadd6b8", "Test product"},
}

func TestUntypedJWTFromOldRelease_VerifiesOnlyUnderLegacyDocuments(t *testing.T) {
	_, _, resolver := fixture152Keys(t)
	for _, fx := range fixtureUntypedJWTs {
		t.Run(fx.name, func(t *testing.T) {
			read, err := ParseCredential([]byte(fx.token))
			if err != nil {
				t.Fatalf("a parse that verifies nothing: %v", err)
			}
			if h, err := read.Hash(); err != nil || h != fx.hash {
				t.Fatalf("Hash() without the option = %s, %v; want %s", h, err, fx.hash)
			}
			if err := read.Verify(WithResolver(resolver)); !errors.Is(err, ErrNonConformingDocument) {
				t.Fatalf("Verify without WithLegacyDocuments: err = %v, want ErrNonConformingDocument", err)
			}
			cred, err := ParseCredential([]byte(fx.token), WithResolver(resolver), WithVerifyProof(), WithLegacyDocuments())
			if err != nil {
				t.Fatalf("with WithLegacyDocuments: %v", err)
			}
			if h, err := cred.Hash(); err != nil || h != fx.hash {
				t.Fatalf("Hash() = %s, %v; want %s", h, err, fx.hash)
			}

			// The signature still covers the payload: one changed byte is refused.
			parts := strings.Split(fx.token, ".")
			payload, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatal(err)
			}
			changed := bytes.Replace(payload, []byte(fx.payloadText), []byte("Fake product"), 1)
			if bytes.Equal(changed, payload) {
				t.Fatalf("payload lacks %q", fx.payloadText)
			}
			tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(changed) + "." + parts[2]
			if _, err := ParseCredential([]byte(tampered), WithResolver(resolver), WithVerifyProof(), WithLegacyDocuments()); err == nil {
				t.Fatal("tampered token verified under WithLegacyDocuments")
			}
		})
	}
}

// Under WithLegacyDocuments a VC 1.1 JWT with no type or an empty one verifies,
// as on v1.15.1 and earlier, but one naming a presentation is never read as a
// credential.
func TestUntypedJWT_TypeUnderLegacyDocuments(t *testing.T) {
	_, _, resolver := fixture152Keys(t)
	priv, err := ethcrypto.HexToECDSA(testIssuerPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		typ  interface{}
		want string
	}{
		{"presentation", []interface{}{"VerifiablePresentation"}, "names a presentation"},
		{"absent", nil, ""},
		{"empty string", "", ""},
		{"empty array", []interface{}{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vcClaim := map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"issuer":            fixture152DID,
				"issuanceDate":      "2026-01-01T00:00:00Z",
				"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
			}
			if tc.typ != nil {
				vcClaim["type"] = tc.typ
			}
			header, _ := json.Marshal(map[string]interface{}{"typ": "JWT", "alg": "ES256K", "kid": fixture152DID + "#key-1"})
			body, _ := json.Marshal(map[string]interface{}{"iss": fixture152DID, "vc": vcClaim})
			input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
			digest := sha256.Sum256([]byte(input))
			sig, err := ethcrypto.Sign(digest[:], priv)
			if err != nil {
				t.Fatal(err)
			}
			token := input + "." + base64.RawURLEncoding.EncodeToString(sig[:64])
			_, err = ParseCredential([]byte(token), WithResolver(resolver), WithVerifyProof(), WithLegacyDocuments())
			if tc.want == "" {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, ErrNonConformingDocument) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}
