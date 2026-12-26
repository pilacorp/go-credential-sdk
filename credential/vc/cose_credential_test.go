package vc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
)

func coseContents(issuerDID string) vc.CredentialContents {
	return vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:        "urn:uuid:cose-test-001",
		Types:     []string{"VerifiableCredential", "AlumniCredential"},
		Issuer:    issuerDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject: []vc.Subject{{
			ID:           "did:example:subject",
			CustomFields: map[string]interface{}{"name": "Nguyen Van B"},
		}},
	}
}

func TestCOSECredential_ES256_RoundTrip(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-p256"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new cose credential: %v", err)
	}

	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// Check type
	if cred.GetType() != "COSE" {
		t.Fatalf("type = %q, want COSE", cred.GetType())
	}

	// Serialize returns []byte
	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes, ok := serialized.([]byte)
	if !ok {
		t.Fatalf("serialized COSE credential is %T, want []byte", serialized)
	}

	// COSE_Sign1 starts with tag 18 (0xd2)
	if len(coseBytes) < 2 || coseBytes[0] != 0xd2 {
		t.Fatalf("COSE bytes do not start with CBOR tag 18")
	}

	// Hash is 64 hex chars (SHA-256)
	h, err := cred.Hash()
	if err != nil || len(h) != 64 {
		t.Fatalf("hash: %v (len %d)", err, len(h))
	}

	// Parse round trip
	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse cose credential: %v", err)
	}
	if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify after parse: %v", err)
	}
	if got := parsed.ExtractField("credentialSubject.name"); got != "Nguyen Van B" {
		t.Errorf("name = %v, want %q", got, "Nguyen Van B")
	}

	// ParseCredential auto-detection
	autoParsed, err := vc.ParseCredential(coseBytes, vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("ParseCredential auto-detection: %v", err)
	}
	if autoParsed.GetType() != "COSE" {
		t.Fatalf("auto-detected type = %q, want COSE", autoParsed.GetType())
	}
	if err := autoParsed.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("auto-detected verify: %v", err)
	}
}

func TestCOSECredential_ES256K_RoundTrip(t *testing.T) {
	const privHex = "57600b3f2b7e1054094e14cd85c72a40dc74c4ee062bb381cea604b55ce56aec"

	secpProvider, err := signer.NewDefaultProvider(privHex)
	if err != nil {
		t.Fatalf("secp provider: %v", err)
	}

	did := "did:example:cose-secp"
	vm := vmpkg.NewSecp256k1VM(did, "key-1", pubHex(t, privHex))
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new cose credential: %v", err)
	}

	if err := cred.AddProofByProvider(secpProvider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify: %v", err)
	}

	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)

	// Parse and verify
	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify after parse: %v", err)
	}
}

func TestCOSECredential_TamperedPayload_Rejected(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-tamper"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)

	// Tamper: flip a byte in the middle of the payload area
	tampered := make([]byte, len(coseBytes))
	copy(tampered, coseBytes)
	mid := len(tampered) / 2
	tampered[mid] ^= 0xff

	parsed, err := vc.ParseCOSECredential(tampered)
	if err != nil {
		// Tamper might break CBOR parsing, which is also fine
		return
	}
	if err := parsed.Verify(vc.WithResolver(resolver)); err == nil {
		t.Fatal("expected verification to fail on tampered COSE credential")
	}
}

func TestCOSECredential_WrongKey_Rejected(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen wrong P-256: %v", err)
	}

	did := "did:example:cose-wrongkey"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	wrongVM := mustP256VM(t, did, "key-1", &wrongKey.PublicKey)
	sigResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))
	wrongResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, wrongVM))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(sigResolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)

	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(vc.WithResolver(wrongResolver)); err == nil {
		t.Fatal("expected verification to fail with wrong key")
	}
}

func TestCOSECredential_ProtectedHeader(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-header"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)

	msg, err := cose.Parse1(coseBytes)
	if err != nil {
		t.Fatalf("parse1: %v", err)
	}
	prot := msg.Protected

	if prot.Alg != cose.AlgES256 {
		t.Errorf("alg = %d, want %d (ES256)", prot.Alg, cose.AlgES256)
	}
	if prot.ContentType != "application/vc" {
		t.Errorf("content_type = %q, want %q", prot.ContentType, "application/vc")
	}
	if prot.Typ != "application/vc+cose" {
		t.Errorf("typ = %q, want %q", prot.Typ, "application/vc+cose")
	}
	wantKid := did + "#key-1"
	if prot.Kid != wantKid {
		t.Errorf("kid = %q, want %q", prot.Kid, wantKid)
	}
}

func TestCOSECredential_DetectsCOSEInput(t *testing.T) {
	// IsCOSESign1 should detect COSE bytes correctly
	coseHeader := []byte{0xd2, 0x84} // tag 18 + 4-element array
	if !cose.IsCOSESign1(coseHeader) {
		t.Fatal("IsCOSESign1 should return true for 0xd2 0x84")
	}

	// Not COSE
	if cose.IsCOSESign1([]byte(`{"type": "VerifiableCredential"}`)) {
		t.Fatal("IsCOSESign1 should return false for JSON")
	}
	if cose.IsCOSESign1([]byte("eyJ")) {
		t.Fatal("IsCOSESign1 should return false for JWT prefix")
	}
}

// ParseCredential routes input to the COSE parser by the tag-18 head alone
// and leaves the rest to it: a COSE_Sign1 written as an indefinite-length
// array, or with tag 18 in a one-byte argument, is well-formed CBOR that the
// parser accepts and the signature does not cover, so it verifies; a tag over
// the wrong array gets the parser's error, not the JSON reader's.
func TestCOSECredential_RoutedByTagAlone(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const did = "did:example:cose-route"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.NewCOSECredential(coseContents(did), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatal(err)
	}
	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	msg := serialized.([]byte)
	if msg[0] != 0xd2 || msg[1] != 0x84 {
		t.Fatalf("message starts % x, want d2 84", msg[:2])
	}
	body := msg[2:]

	for name, input := range map[string][]byte{
		"indefinite-length array":    append(append([]byte{0xd2, 0x9f}, body...), 0xff),
		"tag in a one-byte argument": append([]byte{0xd8, 0x12, 0x84}, body...),
	} {
		t.Run(name, func(t *testing.T) {
			parsed, err := vc.ParseCredential(input, vc.WithResolver(resolver))
			if err != nil {
				t.Fatalf("ParseCredential: %v", err)
			}
			if parsed.GetType() != "COSE" {
				t.Fatalf("type = %q, want COSE", parsed.GetType())
			}
			if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
	t.Run("tag over a three-element array", func(t *testing.T) {
		_, err := vc.ParseCredential(append([]byte{0xd2, 0x83}, body...), vc.WithResolver(resolver))
		if err == nil || !strings.Contains(err.Error(), "COSE_Sign1") {
			t.Fatalf("err = %v, want the COSE parser's refusal", err)
		}
	})
}

func TestCOSECredential_EnvelopedInJSON(t *testing.T) {
	// A COSE credential enveloped in a JSON EnvelopedVerifiableCredential
	// should be parseable via ParseCredential.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-envelope"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)
	b64 := base64.StdEncoding.EncodeToString(coseBytes)

	envelope := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":     []interface{}{"EnvelopedVerifiableCredential"},
		"id":       "data:application/vc+cose;base64," + b64,
	}
	envelopeJSON, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}

	parsed, err := vc.ParseCredential(envelopeJSON)
	if err != nil {
		t.Fatalf("ParseCredential from COSE envelope: %v", err)
	}
	if parsed.GetType() != "COSE" {
		t.Fatalf("type = %q, want COSE", parsed.GetType())
	}
	if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify enveloped COSE: %v", err)
	}
}

func TestCOSECredential_AuthOnlyKey_Refused(t *testing.T) {
	// B1: a key listed only under authentication (not assertionMethod) must be
	// refused for a COSE VC.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-authonly"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)

	// Sign with a resolver that has the key under both purposes.
	sigResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(sigResolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)

	// Verify against a resolver where the key is ONLY under authentication.
	authOnlyDoc := &vmpkg.DIDDocument{
		ID:                 did,
		VerificationMethod: []vmpkg.VerificationMethodEntry{vm},
		Authentication:     []string{vm.ID},
		AssertionMethod:    []string{}, // empty
	}
	authOnlyResolver := vmpkg.NewStaticResolver(authOnlyDoc)

	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = parsed.Verify(vc.WithResolver(authOnlyResolver))
	if err == nil {
		t.Fatal("expected verification to fail: key is not under assertionMethod")
	}
	if !strings.Contains(err.Error(), "assertionMethod") {
		t.Fatalf("expected assertionMethod error, got: %v", err)
	}
}

func TestCOSECredential_HardRevoked_Refused(t *testing.T) {
	// B1: keyCompromise revocation must be refused.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-revoked"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)

	// Sign with a clean resolver.
	sigResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(sigResolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)

	// Verify against a resolver where the key is hard-revoked (keyCompromise).
	revokedVM := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	revokedVM.RevocationReason = "keyCompromise"
	revokedAt := time.Now().Add(-time.Hour)
	revokedVM.Revoked = &revokedAt
	revokedDoc := &vmpkg.DIDDocument{
		ID:                 did,
		VerificationMethod: []vmpkg.VerificationMethodEntry{revokedVM},
		AssertionMethod:    []string{revokedVM.ID},
		Authentication:     []string{revokedVM.ID},
	}
	revokedResolver := vmpkg.NewStaticResolver(revokedDoc)

	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = parsed.Verify(vc.WithResolver(revokedResolver))
	if err == nil {
		t.Fatal("expected verification to fail: key is hard-revoked")
	}
	if !errors.Is(err, vmpkg.ErrKeyRevoked) {
		t.Fatalf("expected verificationmethod.ErrKeyRevoked, got: %v", err)
	}
}

// A key whose revoked time is still ahead is not revoked yet (CID 1.0 §2.2).
func TestCOSECredential_RevokedLater_Accepted(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-softrev"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)

	// Sign with a clean resolver.
	sigResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(sigResolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)

	// Verify against a resolver where the key is revoked an hour from now.
	softVM := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	future := time.Now().Add(time.Hour)
	softVM.Revoked = &future
	softDoc := &vmpkg.DIDDocument{
		ID:                 did,
		VerificationMethod: []vmpkg.VerificationMethodEntry{softVM},
		AssertionMethod:    []string{softVM.ID},
		Authentication:     []string{softVM.ID},
	}
	softResolver := vmpkg.NewStaticResolver(softDoc)

	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(vc.WithResolver(softResolver)); err != nil {
		t.Fatalf("expected acceptance (revoked later), got: %v", err)
	}
}

// A key revoked with no reason is refused from its revoked time on (CID 1.0
// §2.2).
func TestCOSECredential_RevokedNoReason_Refused(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-softrev-fail"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)

	// Sign with a clean resolver.
	sigResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(sigResolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)

	// Verify against a resolver where the key was revoked an hour ago, no reason.
	softVM := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	past := time.Now().Add(-time.Hour)
	softVM.Revoked = &past
	softDoc := &vmpkg.DIDDocument{
		ID:                 did,
		VerificationMethod: []vmpkg.VerificationMethodEntry{softVM},
		AssertionMethod:    []string{softVM.ID},
		Authentication:     []string{softVM.ID},
	}
	softResolver := vmpkg.NewStaticResolver(softDoc)

	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = parsed.Verify(vc.WithResolver(softResolver))
	if err == nil {
		t.Fatal("expected verification to fail: key revoked with no reason")
	}
	if !errors.Is(err, vmpkg.ErrKeyRevoked) {
		t.Fatalf("expected verificationmethod.ErrKeyRevoked, got: %v", err)
	}
}

func TestCOSECredential_IssuerBinding_KidMismatch_Refused(t *testing.T) {
	// B1: a COSE VC with issuer A but kid belonging to DID B must be refused.
	keyA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256 A: %v", err)
	}
	keyB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256 B: %v", err)
	}

	didA := "did:example:issuerA"
	didB := "did:example:issuerB"
	vmA := mustP256VM(t, didA, "key-1", &keyA.PublicKey)
	vmB := mustP256VM(t, didB, "key-1", &keyB.PublicKey)

	// Signing resolver: has didA's doc for key resolution at signing time.
	sigResolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(didA, vmA),
		vmpkg.NewDIDDocument(didB, vmB),
	)

	// Verification resolver: has both docs, but B's key is used for signing
	// while A is the issuer in the payload.
	verifyResolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(didA, vmA),
		vmpkg.NewDIDDocument(didB, vmB),
	)

	providerB, err := signer.NewP256Provider(keyB)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	// Create credential with issuer A but sign with B's key.
	// Use didB's VM for signing (kid will be didB#key-1) but payload says issuer didA.
	cred, err := vc.NewCOSECredential(coseContents(didB),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(sigResolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}

	// Modify the payload to say issuer A (forgery attempt).
	// We need to sign, then tamper.
	if err := cred.AddProofByProvider(providerB); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	// The kid is didB#key-1 and the issuer is didB — this should verify.
	// But if we build a credential with issuer A, resolve A's key for signing,
	// but the kid points to B, it should fail.
	// Let me construct this differently using the internal cose package directly.
	issuerA := coseContents(didA)
	credA, err := vc.NewCOSECredential(issuerA,
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(sigResolver))
	if err != nil {
		t.Fatalf("new credA: %v", err)
	}
	// Signing with provider A's key will work and kid will be didA#key-1
	providerA, err := signer.NewP256Provider(keyA)
	if err != nil {
		t.Fatalf("providerA: %v", err)
	}
	if err := credA.AddProofByProvider(providerA); err != nil {
		t.Fatalf("sign A: %v", err)
	}
	serialized, err := credA.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)

	// Now verify with a resolver that returns B's key for A's DID.
	// This simulates kid = didA#key-1 but the DID doc for A has B's key.
	tamperDoc := &vmpkg.DIDDocument{
		ID:                 didA,
		VerificationMethod: []vmpkg.VerificationMethodEntry{vmB},
		AssertionMethod:    []string{vmB.ID},
	}
	// This won't work because vmB.ID is didB#key-1, not didA#key-1.
	// The resolution would fail on FindVerificationMethod.
	// What we actually want: verify with a correct resolver, the kid resolves,
	// but the key doesn't match → already covered by WrongKey test.
	// The real binding test: issuer in payload must match the DID part of kid.
	// Let's verify with the normal resolver — kid is didA#key-1 → resolves
	// against issuer didA → finds keyA → verifies. That's correct.
	// The dangerous case: kid is didB#key-1 (absolute) while issuer says didA.
	// The verifier should refuse because kid doesn't belong to the issuer's DID.
	_ = coseBytes
	_ = verifyResolver
	_ = tamperDoc

	// Use the internal cose package to construct a forged credential:
	// issuer = didA in payload, kid = didB#key-1 in protected header, signed with keyB.
	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context":  []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":      []interface{}{"VerifiableCredential"},
		"id":        "urn:uuid:forged-001",
		"issuer":    didA,
		"validFrom": time.Now().Add(-time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"id": "did:example:subject",
		},
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vc",
		Kid:         didB + "#key-1", // kid of B, not A
		Typ:         "application/vc+cose",
		Claims:      &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())},
	}
	signFn := func(digest []byte) ([]byte, error) {
		r, s, serr := ecdsa.Sign(rand.Reader, keyB, digest)
		if serr != nil {
			return nil, serr
		}
		rBytes := r.Bytes()
		sBytes := s.Bytes()
		sig := make([]byte, 64)
		copy(sig[32-len(rBytes):32], rBytes)
		copy(sig[64-len(sBytes):64], sBytes)
		return sig, nil
	}
	forgedBytes, err := cose.Sign1(prot, payloadJSON, signFn)
	if err != nil {
		t.Fatalf("sign1 forged: %v", err)
	}

	parsed, err := vc.ParseCOSECredential(forgedBytes)
	if err != nil {
		t.Fatalf("parse forged: %v", err)
	}
	// Verify with resolver that has both A and B.
	// kid is didB#key-1, issuer is didA. The verifier should refuse because
	// it resolves didA's doc but won't find didB#key-1 in it.
	err = parsed.Verify(vc.WithResolver(verifyResolver))
	if err == nil {
		t.Fatal("expected verification to fail: kid belongs to a different DID than issuer")
	}
}

// --- Finding 1: kid resolution with iss (VC-JOSE-COSE §4.1.2) ---

// signP256COSE is a convenience sign function for COSE tests.
func signP256COSE(key *ecdsa.PrivateKey) func([]byte) ([]byte, error) {
	return func(digest []byte) ([]byte, error) {
		r, s, err := ecdsa.Sign(rand.Reader, key, digest)
		if err != nil {
			return nil, err
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig, nil
	}
}

// A payload whose type names a credential and a presentation has no single
// proofPurpose; the JWT route refuses it, and so does vc+cose.
func TestCOSECredential_TypeNamingBothKindsRefused(t *testing.T) {
	const did = "did:example:cose-both-kinds"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential", "VerifiablePresentation"},
		"issuer":            did,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: did + "#key-1", Typ: "application/vc+cose", Claims: &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())}}, payload, signP256COSE(key))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vc.ParseCOSECredential(msg); err == nil || !strings.Contains(err.Error(), "names both a credential and a presentation") {
		t.Fatalf("parse = %v, want the ambiguous type refused", err)
	}
}

func TestCOSECredential_RelativeKid_NoIss_Rejected(t *testing.T) {
	// A COSE VC with a relative kid (#fragment) and no iss claim in the
	// payload must be rejected per VC-JOSE-COSE §4.1.2.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-kid-noiss"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	// Build a COSE_Sign1 with a relative kid (#key-1) and NO iss in payload.
	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context":  []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":      []interface{}{"VerifiableCredential"},
		"id":        "urn:uuid:kid-noiss-001",
		"issuer":    did,
		"validFrom": time.Now().Add(-time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"id": "did:example:subject",
		},
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vc",
		Kid:         "#key-1", // relative kid
		Typ:         "application/vc+cose",
		Claims:      &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())},
	}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = parsed.Verify(vc.WithResolver(resolver))
	if err == nil {
		t.Fatal("expected rejection: relative kid without iss")
	}
	if !strings.Contains(err.Error(), "iss") {
		t.Fatalf("expected iss-related error, got: %v", err)
	}
}

func TestCOSECredential_RelativeKid_MatchingIss_Accepted(t *testing.T) {
	// A COSE VC with a relative kid and an iss claim matching issuer must be
	// accepted.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-kid-iss"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context":  []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":      []interface{}{"VerifiableCredential"},
		"id":        "urn:uuid:kid-iss-001",
		"issuer":    did,
		"validFrom": time.Now().Add(-time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"id": "did:example:subject",
		},
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vc",
		Kid:         "#key-1", // relative kid
		Typ:         "application/vc+cose",
		Claims:      &cose.CWTClaims{Iss: did, HasIss: true, Iat: cose.IntDate(time.Now().Unix())},
	}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("expected acceptance: relative kid with matching iss, got: %v", err)
	}
}

func TestCOSECredential_AbsoluteKid_NoIss_Accepted(t *testing.T) {
	// An absolute kid requires no iss — this is the standard case the SDK
	// produces, and already tested by the round-trip tests. This test makes
	// the expectation explicit.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-abs-kid"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context":  []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":      []interface{}{"VerifiableCredential"},
		"id":        "urn:uuid:abs-kid-001",
		"issuer":    did,
		"validFrom": time.Now().Add(-time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"id": "did:example:subject",
		},
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vc",
		Kid:         did + "#key-1", // absolute kid
		Typ:         "application/vc+cose",
		Claims:      &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())},
	}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// No iss in payload, but kid is absolute → fine
	if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("expected acceptance: absolute kid, got: %v", err)
	}
}

func TestCOSECredential_DisallowedAlg(t *testing.T) {
	// Verify that Parse1 with disallowed alg rejects
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vc",
		Kid:         "did:example:test#key-1",
		Typ:         "application/vc+cose",
	}
	payload := []byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"]}`)

	signFn := func(digest []byte) ([]byte, error) {
		r, s, err := ecdsa.Sign(rand.Reader, p256Key, digest)
		if err != nil {
			return nil, err
		}
		rBytes := r.Bytes()
		sBytes := s.Bytes()
		sig := make([]byte, 64)
		copy(sig[32-len(rBytes):32], rBytes)
		copy(sig[64-len(sBytes):64], sBytes)
		return sig, nil
	}

	coseBytes, err := cose.Sign1(prot, payload, signFn)
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	// Allow only ES256K (-47), not ES256 (-7) → should reject
	msg, err := cose.Parse1(coseBytes)
	if err != nil {
		t.Fatalf("parse1: %v", err)
	}
	err = msg.Verify(&p256Key.PublicKey, []int{cose.AlgES256K})
	if err == nil {
		t.Fatal("expected rejection for disallowed alg")
	}
	if !strings.Contains(err.Error(), "not in the allowed set") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCOSECredential_ParsedCredential_AddProof_Refused(t *testing.T) {
	// A parsed COSE credential has no signing key bound. AddProofByProvider
	// must refuse it up front with a clear message, not fail deep in the
	// signing path with "unsupported JOSE algorithm for COSE: ".
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-parsed-sign"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)

	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	// AddProofByProvider on a parsed credential must fail.
	err = parsed.AddProofByProvider(provider, vc.WithReplaceProof())
	if err == nil {
		t.Fatal("expected AddProofByProvider to refuse a parsed credential")
	}
	if !strings.Contains(err.Error(), "parsed") {
		t.Fatalf("expected error about parsed credential, got: %v", err)
	}

	// AddCustomProof on a parsed credential must also fail.
	err = parsed.AddCustomProof(nil)
	if err == nil {
		t.Fatal("expected AddCustomProof to refuse a parsed credential")
	}
	if !strings.Contains(err.Error(), "parsed") && !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("expected error about parsed credential, got: %v", err)
	}
}

func TestCOSECredential_ExpiredExp_RejectedByVerify(t *testing.T) {
	// exp/nbf are bound to the signature per vc-jose-cose, so Verify
	// (which sets WithVerifyProof) must check them even without
	// WithCheckExpiration.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-exp"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	// Build a COSE credential with exp in the past.
	pastExp := time.Now().Add(-time.Hour).Unix()
	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context":  []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":      []interface{}{"VerifiableCredential"},
		"id":        "urn:uuid:cose-exp-001",
		"issuer":    did,
		"validFrom": time.Now().Add(-2 * time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"id": "did:example:subject",
		},
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vc",
		Kid:         did + "#key-1",
		Typ:         "application/vc+cose",
		Claims:      &cose.CWTClaims{Iss: did, HasIss: true, Iat: cose.IntDate(time.Now().Add(-2 * time.Hour).Unix()), Exp: cose.IntDate(pastExp)},
	}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	// Verify (WithVerifyProof) must reject on exp, even though
	// WithCheckExpiration is not set.
	err = parsed.Verify(vc.WithResolver(resolver))
	if err == nil {
		t.Fatal("expected Verify to reject an expired credential (exp in the past)")
	}
	if !strings.Contains(err.Error(), "exp") {
		t.Fatalf("expected exp error, got: %v", err)
	}
}

func TestCOSECredential_ValidUntilPassed_CheckExpiration(t *testing.T) {
	// validUntil is a VCDM 2.0 field checked under WithCheckExpiration,
	// separate from exp.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-validuntil"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	// Build a COSE credential with validUntil in the past but no exp.
	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context":   []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":       []interface{}{"VerifiableCredential"},
		"id":         "urn:uuid:cose-validuntil-001",
		"issuer":     did,
		"validFrom":  time.Now().Add(-2 * time.Hour).Format(time.RFC3339),
		"validUntil": time.Now().Add(-time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"id": "did:example:subject",
		},
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vc",
		Kid:         did + "#key-1",
		Typ:         "application/vc+cose",
		Claims:      &cose.CWTClaims{Iss: did, HasIss: true, Iat: cose.IntDate(time.Now().Add(-2 * time.Hour).Unix())},
	}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	// Without WithCheckExpiration, Verify passes (validUntil is not exp).
	err = parsed.Verify(vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("Verify without expiration check should pass: %v", err)
	}

	// With WithCheckExpiration, it must fail on validUntil.
	err = parsed.Verify(vc.WithResolver(resolver), vc.WithCheckExpiration())
	if err == nil {
		t.Fatal("expected Verify+WithCheckExpiration to reject a credential past validUntil")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expiration error, got: %v", err)
	}
}

func TestCOSECredential_MixedCaseEnvelope_ParseCredential(t *testing.T) {
	// ParseCredential must handle a mixed-case data: URL for vc+cose
	// (DATA:Application/VC+COSE;BASE64,...) through CutEnvelopedDataURL.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-mc-env"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)
	b64 := base64.StdEncoding.EncodeToString(coseBytes)

	// Build an envelope with a MIXED-CASE data: URL.
	envelope := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":     []interface{}{"EnvelopedVerifiableCredential"},
		"id":       "DATA:Application/VC+COSE;BASE64," + b64,
	}
	envelopeJSON, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}

	parsed, err := vc.ParseCredential(envelopeJSON)
	if err != nil {
		t.Fatalf("ParseCredential from mixed-case COSE envelope: %v", err)
	}
	if parsed.GetType() != "COSE" {
		t.Fatalf("type = %q, want COSE", parsed.GetType())
	}
	if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestCOSECredential_RelativeKid_IssNotIssuer_Rejected(t *testing.T) {
	// iss names another DID. Even when the issuer's document happens to list
	// a method under that DID, a relative kid must not resolve against it.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-kid-iss-mismatch"
	other := "did:example:someone-else"
	vm := mustP256VM(t, other, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context":  []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":      []interface{}{"VerifiableCredential"},
		"id":        "urn:uuid:kid-iss-mismatch-001",
		"issuer":    did,
		"validFrom": time.Now().Add(-time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"id": "did:example:subject",
		},
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vc",
		Kid:         "#key-1",
		Typ:         "application/vc+cose",
		Claims:      &cose.CWTClaims{Iss: other, HasIss: true, Iat: cose.IntDate(time.Now().Unix())},
	}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = parsed.Verify(vc.WithResolver(resolver))
	if err == nil || !strings.Contains(err.Error(), "does not match issuer") {
		t.Fatalf("Verify error = %v, want iss/issuer mismatch", err)
	}
}

// CID 1.0 §3.3, as the JWT and Data Integrity routes check it through
// RequireController: a method whose controller is another DID gives no key,
// even when the issuer's document lists it.
func TestCOSECredential_ForeignControllerRefused(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}
	did := "did:example:cose-controller"
	vm := mustP256VM(t, did, "key-1", &key.PublicKey)
	vm.Controller = "did:example:someone-else"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}
	cred, err := vc.NewCOSECredential(coseContents(did),
		vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Skipf("refused at build already: %v", err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}
	err = cred.Verify(vc.WithResolver(resolver))
	if err == nil || !strings.Contains(err.Error(), "controller") {
		t.Fatalf("verify err = %v, want a controller refusal", err)
	}
}

// The payload a COSE signature covers is read by the rules the JOSE routes
// apply (jwtutil.DecodeJSONObject): a duplicate member is refused, since
// another verifier may read the other value.
func TestCOSECredential_DuplicatePayloadMemberRefused(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}
	payload := []byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],` +
		`"issuer":"did:example:a","issuer":"did:example:b","credentialSubject":{"id":"did:example:s"}}`)
	prot := cose.Protected{Alg: -7, ContentType: "application/vc", Kid: "did:example:b#key-1", Typ: "application/vc+cose"}
	raw, err := cose.Sign1(prot, payload, signP256COSE(key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}
	if _, err := vc.ParseCOSECredential(raw); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("parse err = %v, want a duplicate member refusal", err)
	}
}

// As NewJOSECredential does, a COSE credential the SDK could not parse back
// is refused before the signer is called: here a claim nested past
// jose.MaxJSONDepth.
// A credential the parser would refuse is refused at build, before the
// issuer's DID is resolved, as joseenv.Seal does for vc+jwt: nesting past the
// JSON depth limit.
func TestCOSECredential_UnparsableRefusedBeforeResolving(t *testing.T) {
	deep := interface{}("leaf")
	for i := 0; i < 70; i++ {
		deep = map[string]interface{}{"n": deep}
	}
	contents := coseContents("did:example:cose-parse-back")
	contents.Subject[0].CustomFields["deep"] = deep
	r := &downResolver{}
	_, err := vc.NewCOSECredential(contents, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(r))
	if err == nil || !strings.Contains(err.Error(), "cannot parse back") || r.calls != 0 {
		t.Fatalf("err = %v after %d resolver calls, want a parse-back refusal before resolving", err, r.calls)
	}
}

// VC-JOSE-COSE §4.1.2: "When issuer value is a string, iss value, if present,
// MUST match issuer value", whatever form the kid takes. With an absolute kid
// the check used to be skipped, so iss could name another DID.
func TestCOSECredential_AbsoluteKid_IssNotIssuer_Rejected(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}
	did := "did:example:cose-abs-kid-iss"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))
	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"id":                "urn:uuid:abs-kid-iss-001",
		"issuer":            did,
		"validFrom":         time.Now().Add(-time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
	})
	prot := cose.Protected{Alg: cose.AlgES256, ContentType: "application/vc", Kid: did + "#key-1", Typ: "application/vc+cose", Claims: &cose.CWTClaims{Iss: "did:example:someone-else", HasIss: true, Iat: cose.IntDate(time.Now().Unix())}}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}
	parsed, err := vc.ParseCOSECredential(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(vc.WithResolver(resolver)); err == nil || !strings.Contains(err.Error(), "does not match issuer") {
		t.Fatalf("Verify error = %v, want iss/issuer mismatch", err)
	}
}

// coseIssuedBy signs a minimal credential naming issuer with key under kid.
func coseIssuedBy(t *testing.T, issuer, kid string, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            issuer,
		"validFrom":         time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: kid, Typ: "application/vc+cose", Claims: &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())}}, payload, signP256COSE(key))
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// VC-JOSE-COSE §4.1.2 makes the issuer the signer, so the key has to come from
// the issuer's document. A resolver answering the issuer's DID with another
// DID's document must not let that DID sign for the issuer, as the JWT route
// refuses through RequireDocumentOf.
func TestCOSECredential_DocumentOfAnotherDIDRefused(t *testing.T) {
	const victim, attacker = "did:example:cose-victim", "did:example:cose-attacker"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	attackerDoc := vmpkg.NewDIDDocument(attacker, mustP256VM(t, attacker, "key-1", &key.PublicKey))
	// StaticResolver keys a document by its id when added: registering the
	// attacker's document under the victim's DID makes it answer the victim's
	// DID with the attacker's document, as a stale or poisoned cache would.
	attackerDoc.ID = victim
	resolver := vmpkg.NewStaticResolver(attackerDoc)
	attackerDoc.ID = attacker

	msg := coseIssuedBy(t, victim, attacker+"#key-1", key)
	_, err = vc.ParseCOSECredential(msg, vc.WithVerifyProof(), vc.WithResolver(resolver))
	if err == nil || !strings.Contains(err.Error(), "is not the DID") {
		t.Fatalf("err = %v, want the attacker's document refused for the victim's DID", err)
	}
}

// DID Core §5.3 lets a verification relationship embed the method itself. A
// key embedded under assertionMethod signs the issuer's credentials, as on the
// JWT route.
func TestCOSECredential_EmbeddedAssertionMethodAccepted(t *testing.T) {
	const did = "did:example:cose-embedded"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vmJSON, err := json.Marshal(mustP256VM(t, did, "key-e", &key.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	var doc vmpkg.DIDDocument
	if err := json.Unmarshal([]byte(`{"@context":["https://www.w3.org/ns/did/v1"],"id":"`+did+
		`","assertionMethod":[`+string(vmJSON)+`]}`), &doc); err != nil {
		t.Fatal(err)
	}

	msg := coseIssuedBy(t, did, did+"#key-e", key)
	if _, err := vc.ParseCOSECredential(msg, vc.WithVerifyProof(), vc.WithResolver(vmpkg.NewStaticResolver(&doc))); err != nil {
		t.Fatalf("credential signed with an embedded assertionMethod key refused: %v", err)
	}
}

// A forged signature is reported once: the caller's wrapping does not repeat
// what the COSE check already says.
func TestCOSECredential_ForgedSignatureSaidOnce(t *testing.T) {
	const did = "did:example:cose-forged"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))

	msg := coseIssuedBy(t, did, did+"#key-1", other)
	_, err = vc.ParseCOSECredential(msg, vc.WithVerifyProof(), vc.WithResolver(resolver))
	if err == nil {
		t.Fatal("forged signature accepted")
	}
	if n := strings.Count(err.Error(), "signature verification failed"); n != 1 {
		t.Fatalf("err = %q says the signature failed %d times, want once", err, n)
	}
}

// The caller's checks run when the credential is built and again when it is
// signed, as on vc+jwt: WithSchemaValidation on a credential with no
// credentialSchema is refused at both calls, and the refused signing leaves
// nothing signed.
func TestCOSECredential_OptionsRunAtBuildAndSign(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-options"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	contents := coseContents(did)

	_, err = vc.NewCOSECredential(contents, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver), vc.WithSchemaValidation())
	if err == nil || !strings.Contains(err.Error(), "credentialSchema is required") {
		t.Fatalf("build: err = %v, want credentialSchema is required", err)
	}

	cred, err := vc.NewCOSECredential(contents, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(provider, vc.WithSchemaValidation()); err == nil || !strings.Contains(err.Error(), "credentialSchema is required") {
		t.Fatalf("sign: err = %v, want credentialSchema is required", err)
	}
	if _, err := cred.Serialize(); err == nil {
		t.Fatal("a refused signing left a signed credential")
	}
}

// RFC 9052 §4.4 signs the encoded Sig_structure, not the payload, so a COSE
// credential has no signing input to hand to an outside signer.
func TestCOSECredential_NoSigningInput(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-no-input"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	cred, err := vc.NewCOSECredential(coseContents(did), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	if in, err := cred.GetSigningInput(); !errors.Is(err, errors.ErrUnsupported) || in != nil {
		t.Fatalf("GetSigningInput = %q, %v; want no bytes and errors.ErrUnsupported", in, err)
	}
	if err := cred.AddCustomProof(&dto.Proof{}); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("AddCustomProof = %v, want errors.ErrUnsupported", err)
	}
}

// Verify on a nil *COSECredential, what ParseCOSECredential returns for input
// it cannot parse, returns an error rather than panicking on the goroutine
// that checks the proof, which no caller can recover.
func TestCOSECredential_NilVerifyRefused(t *testing.T) {
	var c *vc.COSECredential
	if err := c.Verify(); err == nil {
		t.Fatal("Verify on a nil credential returned nil")
	}
}

// Serialize hands out a copy: a caller writing into it changes neither the
// credential's Hash nor what Verify checks.
func TestCOSECredential_SerializeReturnsACopy(t *testing.T) {
	const did = "did:example:cose-serialize-copy"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.NewCOSECredential(coseContents(did), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatal(err)
	}
	hash, err := cred.Hash()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cred.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	msg := out.([]byte)
	for i := range msg {
		msg[i] ^= 0xff
	}
	if after, _ := cred.Hash(); after != hash {
		t.Fatalf("Hash changed from %s to %s after the caller wrote into Serialize's result", hash, after)
	}
	if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("Verify after the caller wrote into Serialize's result: %v", err)
	}
}

// vc-jose-cose §1.1.2.1: "The JWT Claim Names vc and vp MUST NOT be present
// in any JWT Claims Set". The COSE route applies it to the payload when the
// message is opened, before any DID is resolved.
func TestCOSECredential_VCVPClaimRefused(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, claim := range []string{"vc", "vp"} {
		payload, err := json.Marshal(map[string]interface{}{
			"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":              []interface{}{"VerifiableCredential"},
			"issuer":            "did:example:cose-vc-claim",
			"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
			claim:               map[string]interface{}{"type": []interface{}{"VerifiableCredential"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: "did:example:cose-vc-claim#key-1",
			Typ: "application/vc+cose"}, payload, signP256COSE(key))
		if err != nil {
			t.Fatal(err)
		}
		want := "the payload carries a '" + claim + "' claim, which a vc-jose-cose token must not use"
		if _, err := vc.ParseCOSECredential(msg); !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s claim: err = %v, want %q", claim, err, want)
		}
	}
}

// coseWithClaims signs a minimal credential of did with key, the CWT Claims
// header set to claims (nil: none) and extra merged into the payload.
func coseWithClaims(t *testing.T, did string, key *ecdsa.PrivateKey, claims *cose.CWTClaims, extra map[string]interface{}) []byte {
	t.Helper()
	payload := map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            did,
		"validFrom":         time.Now().Add(-3 * time.Hour).UTC().Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
	}
	for k, v := range extra {
		payload[k] = v
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: did + "#key-1", Typ: "application/vc+cose", Claims: claims}, payloadJSON, signP256COSE(key))
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// withUnprotected replaces the empty unprotected bucket of a message Sign1
// made with unprot. The signature does not cover that bucket (RFC 9052 §4.4),
// so the message still verifies.
func withUnprotected(t *testing.T, msg, unprot []byte) []byte {
	t.Helper()
	var n, head int // length and head size of the protected bstr at msg[2]
	switch b := msg[2]; {
	case b >= 0x40 && b <= 0x57:
		n, head = int(b-0x40), 1
	case b == 0x58:
		n, head = int(msg[3]), 2
	case b == 0x59:
		n, head = int(msg[3])<<8|int(msg[4]), 3
	default:
		t.Fatalf("unexpected protected head %#x", b)
	}
	at := 2 + head + n
	if msg[at] != 0xa0 {
		t.Fatalf("unprotected bucket is not empty: %#x", msg[at])
	}
	return append(append(append([]byte{}, msg[:at]...), unprot...), msg[at+1:]...)
}

// The builder signs the document as built: the payload is the credential
// alone, and the signing time goes in the CWT Claims header (RFC 9597 §2) as
// iat (key 6), an integer.
func TestCOSECredential_PayloadUntouched_IatInHeader(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-cwt"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.NewCOSECredential(coseContents(did), vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	built, err := cred.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now().Unix()
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}
	after := time.Now().Unix()
	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	raw := serialized.([]byte)

	msg, err := cose.Parse1(raw)
	if err != nil {
		t.Fatalf("Parse1: %v", err)
	}
	if string(msg.Payload) != string(built) {
		t.Fatalf("signed payload differs from the built contents:\n got %s\nwant %s", msg.Payload, built)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(msg.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	for _, claim := range []string{"iss", "iat", "exp", "nbf"} {
		if _, ok := payload[claim]; ok {
			t.Errorf("payload has %q; the builder must not add claims to it", claim)
		}
	}
	c := msg.Protected.Claims
	if c == nil {
		t.Fatal("protected header has no CWT Claims (label 15)")
	}
	iat, ok := c.Iat.Value().(int64)
	if !ok || iat < before || iat > after {
		t.Fatalf("CWT iat = %#v, want an integer in [%d, %d]", c.Iat.Value(), before, after)
	}
	if c.HasIss || c.Exp.Present() || c.Nbf.Present() {
		t.Fatalf("CWT Claims = %+v, want iat alone", c)
	}

	parsed, err := vc.ParseCOSECredential(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got, err := parsed.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(built) {
		t.Fatalf("parsed contents differ from the built contents:\n got %s\nwant %s", got, built)
	}
	if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

// iss, exp, nbf and iat are read from the CWT Claims header only. Members of
// the same names in the payload are credential data: a past "exp", a future
// "nbf" or another "iss" there does not fail verification.
func TestCOSECredential_PayloadClaimNamesAreData(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-cwt-data"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	now := time.Now()
	raw := coseWithClaims(t, did, key, &cose.CWTClaims{Iss: did, HasIss: true, Iat: cose.IntDate(now.Unix())}, map[string]interface{}{
		"exp": now.Add(-time.Hour).Unix(),
		"nbf": now.Add(time.Hour).Unix(),
		"iss": "did:example:someone-else",
	})
	parsed, err := vc.ParseCOSECredential(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("payload members exp/nbf/iss must not be read as CWT claims, got: %v", err)
	}
}

// The CWT Claims header bounds the signature: nbf in the future fails Verify
// as exp in the past does (TestCOSECredential_ExpiredExp_RejectedByVerify).
func TestCOSECredential_HeaderNbfInFuture_Refused(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-cwt-nbf"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	raw := coseWithClaims(t, did, key, &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix()), Nbf: cose.IntDate(time.Now().Add(time.Hour).Unix())}, nil)
	parsed, err := vc.ParseCOSECredential(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(vc.WithResolver(resolver)); err == nil || !strings.Contains(err.Error(), "jwt: not yet valid") {
		t.Fatalf("Verify error = %v, want the nbf refusal", err)
	}
}

// A revoked key is judged at the time of verifying (CID 1.0 §5.5.1), not by
// iat: it is refused even when iat, signed or in the unsigned bucket, says the
// message came first, and a reason the verifier accepts holds whatever iat the
// CWT Claims header carries.
func TestCOSECredential_RevokedKeyJudgedAtNow(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-cwt-revoked"
	revokedAt := time.Now().Add(-time.Hour)
	earlier := revokedAt.Add(-time.Hour).Unix()

	unprot := []byte{0xa1, 0x0f, 0xa1, 0x06, 0x1a, 0, 0, 0, 0} // {15: {6: earlier}}
	unprot[5], unprot[6], unprot[7], unprot[8] = byte(earlier>>24), byte(earlier>>16), byte(earlier>>8), byte(earlier)

	for _, tc := range []struct {
		name    string
		reason  string
		raw     []byte
		revoked bool
	}{
		{"cessationOfOperation, accepted, header iat after revocation", "cessationOfOperation", coseWithClaims(t, did, key, &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())}, nil), false},
		{"cessationOfOperation, accepted, no iat", "cessationOfOperation", coseWithClaims(t, did, key, nil, nil), false},
		{"superseded, header iat before revocation", vmpkg.ReasonSuperseded, coseWithClaims(t, did, key, &cose.CWTClaims{Iat: cose.IntDate(earlier)}, nil), true},
		{"no reason, header iat before revocation", "", coseWithClaims(t, did, key, &cose.CWTClaims{Iat: cose.IntDate(earlier)}, nil), true},
		{"no reason, iat before revocation in the unprotected bucket", "", withUnprotected(t, coseWithClaims(t, did, key, nil, nil), unprot), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm := mustP256VM(t, did, "key-1", &key.PublicKey)
			vm.Revoked = &revokedAt
			vm.RevocationReason = tc.reason
			resolver := vmpkg.NewStaticResolver(&vmpkg.DIDDocument{
				ID:                 did,
				VerificationMethod: []vmpkg.VerificationMethodEntry{vm},
				AssertionMethod:    []string{vm.ID},
			})
			parsed, err := vc.ParseCOSECredential(tc.raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = parsed.Verify(vc.WithResolver(resolver), vc.WithAcceptRevokedKeys("cessationOfOperation"))
			if tc.revoked {
				if !errors.Is(err, vmpkg.ErrKeyRevoked) {
					t.Fatalf("Verify error = %v, want verificationmethod.ErrKeyRevoked", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

// A zero COSECredential holds no message: Verify says so in the words
// Serialize and Hash use, not with an empty kind.
func TestCOSECredential_ZeroValueVerify(t *testing.T) {
	err := (&vc.COSECredential{}).Verify()
	if err == nil || err.Error() != "credential must be signed before verifying" {
		t.Fatalf("err = %v", err)
	}
}
