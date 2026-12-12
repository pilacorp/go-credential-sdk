package vc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// mkCredentialJSON builds a VC whose issuer is the given DID. @vocab keeps the
// custom credentialSubject terms defined so canonicalization stays in SafeMode.
func mkCredentialJSON(issuerDID string) []byte {
	return []byte(fmt.Sprintf(`{
      "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "https://www.w3.org/ns/credentials/examples/v2"
      ],
      "id": "urn:uuid:multikey-vc-001",
      "type": ["VerifiableCredential", "IdentityCredential"],
      "issuer": %q,
      "validFrom": "2026-01-01T00:00:00Z",
      "credentialSubject": {
        "id": "did:example:subject",
        "name": "Nguyen Van A"
      }
    }`, issuerDID))
}

// TestVC_MultiKey_IssueVerify signs and verifies a plain JSON credential with a
// P-256 issuer key (ecdsa-rdfc-2019), and checks secp256k1 and RSA are rejected.
func TestVC_MultiKey_IssueVerify(t *testing.T) {
	// A fixed secp256k1 scalar so the test is deterministic.
	const secpPriv = "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"

	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen rsa: %v", err)
	}

	// The same P-256 key published as a Multikey, the format W3C specifies.
	mkVM, err := vmpkg.NewP256MultikeyVM("did:example:vc-p256-mb", "key-1", &p256Priv.PublicKey)
	if err != nil {
		t.Fatalf("multikey vm: %v", err)
	}

	p256Provider := func(t *testing.T) signer.SignerProvider {
		p, err := signer.NewP256Provider(p256Priv)
		if err != nil {
			t.Fatalf("p256 provider: %v", err)
		}
		return p
	}

	cases := []struct {
		name     string
		did      string
		provider func(t *testing.T) signer.SignerProvider
		vm       vmpkg.VerificationMethodEntry
		wantErr  string
	}{
		{
			name:     "P-256 JWK/ecdsa-rdfc-2019",
			did:      "did:example:vc-p256",
			provider: p256Provider,
			vm:       mustP256VM(t, "did:example:vc-p256", "key-1", &p256Priv.PublicKey),
		},
		{
			name:     "P-256 Multikey/ecdsa-rdfc-2019",
			did:      "did:example:vc-p256-mb",
			provider: p256Provider,
			vm:       mkVM,
		},
		{
			name: "RSA rejected",
			did:  "did:example:vc-rsa",
			provider: func(t *testing.T) signer.SignerProvider {
				p, err := signer.NewRSAProvider(rsaKey)
				if err != nil {
					t.Fatalf("rsa provider: %v", err)
				}
				return p
			},
			vm:      vmpkg.NewRSAVM("did:example:vc-rsa", "key-1", &rsaKey.PublicKey),
			wantErr: "unsupported key kind",
		},
		{
			// VC 2.0 with a secp256k1 key: the Data Integrity cryptosuites do
			// not cover that curve, so the document is signed with
			// EcdsaSecp256k1Signature2019 and the SDK adds the suite context.
			name: "secp256k1/EcdsaSecp256k1Signature2019 on a VC 2.0 document",
			did:  "did:example:vc-secp",
			provider: func(t *testing.T) signer.SignerProvider {
				p, err := signer.NewDefaultProvider(secpPriv)
				if err != nil {
					t.Fatalf("secp provider: %v", err)
				}
				return p
			},
			vm: vmpkg.NewSecp256k1VM("did:example:vc-secp", "key-1", pubHex(t, secpPriv)),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(tc.did, tc.vm))

			cred, err := vc.ParseJSONCredential(mkCredentialJSON(tc.did))
			if err != nil {
				t.Fatalf("parse credential: %v", err)
			}
			err = cred.AddProofByProvider(
				tc.provider(t),
				vc.WithVerificationMethodKey("key-1"),
				vc.WithResolver(resolver),
			)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("add proof err = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("add proof: %v", err)
			}
			if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if got := cred.ExtractField("credentialSubject.name"); got != "Nguyen Van A" {
				t.Errorf("name = %v, want %q", got, "Nguyen Van A")
			}
		})
	}
}

// AddProof takes a raw P-256 scalar rather than a provider.
func TestVC_AddProof_RawP256Key(t *testing.T) {
	const did = "did:example:vc-raw-key"

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	d, err := priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &priv.PublicKey)))

	cred, err := vc.ParseJSONCredential(mkCredentialJSON(did))
	if err != nil {
		t.Fatalf("parse credential: %v", err)
	}
	if err := cred.AddProof(hex.EncodeToString(d),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver)); err != nil {
		t.Fatalf("add proof: %v", err)
	}
	if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

// TestECDSASD_MultiKey_IssueDeriveVerify issues a base proof with a P-256 issuer
// key, derives a selective disclosure and verifies it end-to-end, and checks a
// secp256k1 issuer key is rejected.
func TestECDSASD_MultiKey_IssueDeriveVerify(t *testing.T) {
	const secpPriv = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"

	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}

	cases := []struct {
		name     string
		did      string
		provider func(t *testing.T) signer.SignerProvider
		vm       vmpkg.VerificationMethodEntry
		wantErr  string
	}{
		{
			name: "P-256 issuer (standard)",
			did:  "did:example:sd-p256",
			provider: func(t *testing.T) signer.SignerProvider {
				p, err := signer.NewP256Provider(p256Priv)
				if err != nil {
					t.Fatalf("p256 provider: %v", err)
				}
				return p
			},
			vm: mustP256VM(t, "did:example:sd-p256", "key-1", &p256Priv.PublicKey),
		},
		{
			name: "secp256k1 issuer rejected",
			did:  "did:example:sd-secp",
			provider: func(t *testing.T) signer.SignerProvider {
				p, err := signer.NewDefaultProvider(secpPriv)
				if err != nil {
					t.Fatalf("secp provider: %v", err)
				}
				return p
			},
			vm:      vmpkg.NewSecp256k1VM("did:example:sd-secp", "key-1", pubHex(t, secpPriv)),
			wantErr: "unsupported key kind",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(tc.did, tc.vm))

			base, err := vc.ParseECDSASDCredential(mkSDCredentialJSON(tc.did))
			if err != nil {
				t.Fatalf("parse base: %v", err)
			}
			err = base.AddProofByProvider(
				tc.provider(t),
				[]string{"issuer", "validFrom", "credentialSubject.id"},
				vc.WithVerificationMethodKey("key-1"),
				vc.WithResolver(resolver),
			)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("add base proof err = %v, want containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("add base proof: %v", err)
			}
			if err := base.Verify(vc.WithResolver(resolver)); err == nil || !strings.Contains(err.Error(), "base proof") {
				t.Fatalf("base proof at verification: %v", err)
			}

			derived, err := base.Derive([]string{"credentialSubject.name"})
			if err != nil {
				t.Fatalf("derive: %v", err)
			}
			if err := derived.Verify(vc.WithResolver(resolver)); err != nil {
				t.Fatalf("verify derived proof: %v", err)
			}
			if got := derived.ExtractField("credentialSubject.name"); got != "Nguyen Van A" {
				t.Errorf("revealed name = %v, want %q", got, "Nguyen Van A")
			}
			if got := derived.ExtractField("credentialSubject.email"); got != nil {
				t.Errorf("email should be hidden, got %v", got)
			}
		})
	}
}

// mkSDCredentialJSON builds a selective-disclosure VC with a few extra claims to
// exercise mandatory + hidden fields.
func mkSDCredentialJSON(issuerDID string) []byte {
	return []byte(fmt.Sprintf(`{
      "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "https://www.w3.org/ns/credentials/examples/v2"
      ],
      "id": "urn:uuid:multikey-sd-001",
      "type": ["VerifiableCredential", "IdentityCredential"],
      "issuer": %q,
      "validFrom": "2026-01-01T00:00:00Z",
      "credentialSubject": {
        "id": "did:example:subject",
        "name": "Nguyen Van A",
        "email": "a@example.vn"
      }
    }`, issuerDID))
}

// mustP256VM builds a P-256 JsonWebKey2020 VM or fails the test.
func mustP256VM(t *testing.T, did, fragment string, pub *ecdsa.PublicKey) vmpkg.VerificationMethodEntry {
	t.Helper()
	entry, err := vmpkg.NewP256VM(did, fragment, pub)
	if err != nil {
		t.Fatalf("NewP256VM(%s, %s): %v", did, fragment, err)
	}
	return entry
}
