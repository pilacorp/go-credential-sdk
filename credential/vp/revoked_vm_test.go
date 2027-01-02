package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// A cached document must still reject a holder key revoked outside authentication.
func TestVP_RevocationSurvivesDocumentCache(t *testing.T) {
	const did = "did:example:holder"
	provider := mustP256Signer(t)
	key := mustP256VM(t, did, "key-1", provider.Public())
	key.Type = "JsonWebKey"
	original := vp.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, key)))
	pres, err := vp.NewJOSEPresentation(joseVPContents(did), original)
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatal(err)
	}
	if err := pres.Verify(original); err != nil {
		t.Fatalf("before revocation: %v", err)
	}

	revoked := key
	at := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	revoked.ID, revoked.Revoked = "#key-1", &at
	roundTrip := func(value any) *vmpkg.DIDDocument {
		t.Helper()
		var doc vmpkg.DIDDocument
		if err := json.Unmarshal(mustMarshal(t, value), &doc); err != nil {
			t.Fatal(err)
		}
		return &doc
	}
	published := roundTrip(map[string]any{
		"id":                   did,
		"verificationMethod":   []vmpkg.VerificationMethodEntry{key},
		"authentication":       []string{key.ID},
		"capabilityInvocation": []vmpkg.VerificationMethodEntry{revoked},
	})
	check := func(name string, doc *vmpkg.DIDDocument) {
		t.Helper()
		resolve := vp.WithResolver(vmpkg.NewStaticResolver(doc))
		if err := pres.Verify(resolve); !errors.Is(err, vmpkg.ErrKeyRevoked) {
			t.Errorf("%s: verify returned %v, want ErrKeyRevoked", name, err)
		}
		if _, err := vp.NewJOSEPresentation(joseVPContents(did), resolve, vp.WithVerificationMethodKey(key.ID)); !errors.Is(err, vmpkg.ErrKeyRevoked) {
			t.Errorf("%s: pinned signing key returned %v, want ErrKeyRevoked", name, err)
		}
	}
	check("published", published)
	check("cached", roundTrip(published))
}

// Signing a presentation must refuse a revoked verification method, and pinning
// the key that replaced it must still work.
func TestVP_RevokedVMRejectedAtSigning(t *testing.T) {
	const did = "did:example:vp-rotated"

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	// A rotation leaves a revoked #key-1 next to an active #key-2.
	revokedAt := time.Now().Add(-time.Hour)
	old := mustP256VM(t, did, "key-1", &priv.PublicKey)
	old.Revoked = &revokedAt
	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(did, old, mustP256VM(t, did, "key-2", &priv.PublicKey)))

	t.Run("default skips revoked key-1", func(t *testing.T) {
		pres, err := vp.ParseJSONPresentation(vpDoc(did))
		if err != nil {
			t.Fatalf("parse vp: %v", err)
		}
		if err := pres.AddProofByProvider(prov, vp.WithResolver(resolver)); err != nil {
			t.Fatalf("sign vp: %v", err)
		}
		if err := pres.Verify(vp.WithResolver(resolver)); err != nil {
			t.Fatalf("verify vp: %v", err)
		}
	})

	t.Run("pinned revoked key-1 is rejected", func(t *testing.T) {
		pres, err := vp.ParseJSONPresentation(vpDoc(did))
		if err != nil {
			t.Fatalf("parse vp: %v", err)
		}
		err = pres.AddProofByProvider(prov, vp.WithResolver(resolver), vp.WithVerificationMethodKey("key-1"))
		if err == nil || !strings.Contains(err.Error(), "was revoked at") {
			t.Fatalf("sign vp err = %v, want a revoked-key error", err)
		}
	})

	t.Run("pinned key-2 signs and verifies", func(t *testing.T) {
		pres, err := vp.ParseJSONPresentation(vpDoc(did))
		if err != nil {
			t.Fatalf("parse vp: %v", err)
		}
		if err := pres.AddProofByProvider(prov,
			vp.WithResolver(resolver), vp.WithVerificationMethodKey("key-2")); err != nil {
			t.Fatalf("sign vp: %v", err)
		}
		if err := pres.Verify(vp.WithResolver(resolver)); err != nil {
			t.Fatalf("verify vp: %v", err)
		}
	})
}
