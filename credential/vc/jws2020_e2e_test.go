package vc_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

const jwsIssuerDID = "did:example:jws-issuer"

func rsaJWKDIDDoc(t *testing.T, did string, pub *rsa.PublicKey) *verificationmethod.DIDDocument {
	t.Helper()
	vmID := did + "#key-1"
	return &verificationmethod.DIDDocument{
		ID: did,
		VerificationMethod: []verificationmethod.VerificationMethodEntry{{
			ID:         vmID,
			Type:       "JsonWebKey2020",
			Controller: did,
			PublicKeyJwk: &verificationmethod.JWK{
				Kty: "RSA",
				N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
			},
		}},
		AssertionMethod: []string{vmID},
		Authentication:  []string{vmID},
	}
}

func jwsCredentialJSON() []byte {
	return []byte(fmt.Sprintf(`{
      "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "https://www.w3.org/ns/credentials/examples/v2"
      ],
      "id": "urn:uuid:jws-e2e-001",
      "type": ["VerifiableCredential", "IdentityCredential"],
      "issuer": %q,
      "validFrom": "2026-01-01T00:00:00Z",
      "credentialSubject": {
        "id": "did:example:subject",
        "name": "Nguyen Van A"
      }
    }`, jwsIssuerDID))
}

// issueJWS signs through jsonmap, not vc: vc issues ecdsa-rdfc-2019 with a P-256
// key only, so JsonWebSignature2020 is verify-only (legacy VCs).
func issueJWS(t *testing.T, resolver *memResolver, priv *rsa.PrivateKey) []byte {
	t.Helper()
	rsaProvider, err := signer.NewRSAProvider(priv)
	if err != nil {
		t.Fatalf("rsa provider: %v", err)
	}
	var m jsonmap.JSONMap
	if err := json.Unmarshal(jwsCredentialJSON(), &m); err != nil {
		t.Fatalf("unmarshal credential: %v", err)
	}
	if err := m.AddJWSProof(rsaProvider, jwsIssuerDID+"#key-1", "assertionMethod"); err != nil {
		t.Fatalf("add jws proof: %v", err)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	cred, err := vc.ParseJSONCredential(b)
	if err != nil {
		t.Fatalf("parse signed: %v", err)
	}
	if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify jws proof: %v", err)
	}
	return b
}

func TestJWS2020EndToEnd_IssueVerify(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen rsa key: %v", err)
	}
	resolver := &memResolver{docs: map[string]*verificationmethod.DIDDocument{
		jwsIssuerDID: rsaJWKDIDDoc(t, jwsIssuerDID, &priv.PublicKey),
	}}

	signedBytes := issueJWS(t, resolver, priv)

	cred, err := vc.ParseJSONCredential(signedBytes)
	if err != nil {
		t.Fatalf("parse signed: %v", err)
	}
	if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify signed: %v", err)
	}
	if got := cred.ExtractField("credentialSubject.name"); got != "Nguyen Van A" {
		t.Errorf("name = %v, want %q", got, "Nguyen Van A")
	}
}

func TestJWS2020EndToEnd_TamperRejected(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen rsa key: %v", err)
	}
	resolver := &memResolver{docs: map[string]*verificationmethod.DIDDocument{
		jwsIssuerDID: rsaJWKDIDDoc(t, jwsIssuerDID, &priv.PublicKey),
	}}
	signedBytes := issueJWS(t, resolver, priv)

	var doc map[string]interface{}
	if err := json.Unmarshal(signedBytes, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if cs, ok := doc["credentialSubject"].(map[string]interface{}); ok {
		cs["name"] = "Someone Else"
	}
	tamperedBytes, _ := json.Marshal(doc)

	tampered, err := vc.ParseJSONCredential(tamperedBytes)
	if err != nil {
		t.Fatalf("parse tampered: %v", err)
	}
	if err := tampered.Verify(vc.WithResolver(resolver)); err == nil {
		t.Fatal("tampered credential must not verify")
	}
	// The legacy check signs a different input, so it cannot let a proof
	// made now through.
	if err := tampered.Verify(vc.WithResolver(resolver), vc.WithKnownContexts(doc["@context"]), vc.WithLegacyDocuments()); err == nil {
		t.Fatal("tampered credential must not verify under WithLegacyDocuments")
	}
}

func TestJWS2020EndToEnd_WrongKeyRejected(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen rsa key: %v", err)
	}
	resolver := &memResolver{docs: map[string]*verificationmethod.DIDDocument{
		jwsIssuerDID: rsaJWKDIDDoc(t, jwsIssuerDID, &priv.PublicKey),
	}}
	signedBytes := issueJWS(t, resolver, priv)

	otherPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen other rsa key: %v", err)
	}
	badResolver := &memResolver{docs: map[string]*verificationmethod.DIDDocument{
		jwsIssuerDID: rsaJWKDIDDoc(t, jwsIssuerDID, &otherPriv.PublicKey),
	}}
	cred, err := vc.ParseJSONCredential(signedBytes)
	if err != nil {
		t.Fatalf("parse signed: %v", err)
	}
	if err := cred.Verify(vc.WithResolver(badResolver)); err == nil {
		t.Fatal("credential must not verify against the wrong issuer key")
	}
}

// Only the canonical base64url spelling, with no padding or line break, of the signature may verify.
func TestJWS2020EndToEnd_NonCanonicalSignatureRejected(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen rsa key: %v", err)
	}
	resolver := &memResolver{docs: map[string]*verificationmethod.DIDDocument{
		jwsIssuerDID: rsaJWKDIDDoc(t, jwsIssuerDID, &priv.PublicKey),
	}}
	signedBytes := issueJWS(t, resolver, priv)

	var doc map[string]interface{}
	if err := json.Unmarshal(signedBytes, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	proof := doc["proof"].(map[string]interface{})
	jws := proof["jws"].(string)
	sig := jws[strings.LastIndex(jws, ".")+1:]
	want, _ := base64.RawURLEncoding.DecodeString(sig)

	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	alt := ""
	for _, c := range alphabet {
		cand := sig[:len(sig)-1] + string(c)
		if cand == sig {
			continue
		}
		if got, err := base64.RawURLEncoding.DecodeString(cand); err == nil && bytes.Equal(got, want) {
			alt = cand
			break
		}
	}
	if alt == "" {
		t.Fatal("a 256-byte signature leaves spare bits in its last character")
	}
	for name, spelling := range map[string]string{
		"spare bits": alt,
		"line feed":  sig[:8] + "\n" + sig[8:],
		"CR LF":      sig + "\r\n",
		"padding":    sig + "==",
	} {
		proof["jws"] = jws[:len(jws)-len(sig)] + spelling
		editedBytes, _ := json.Marshal(doc)

		edited, err := vc.ParseJSONCredential(editedBytes)
		if err != nil {
			t.Fatalf("%s: parse edited: %v", name, err)
		}
		if err := edited.Verify(vc.WithResolver(resolver)); err == nil {
			t.Errorf("%s: a non-canonical base64url signature must not verify", name)
		}
	}
}
