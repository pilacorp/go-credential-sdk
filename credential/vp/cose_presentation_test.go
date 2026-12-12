package vp_test

import (
	"context"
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
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
)

func coseVPContents(holderDID string) vp.PresentationContents {
	return vp.PresentationContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:      "urn:uuid:cose-vp-001",
		Types:   []string{"VerifiablePresentation"},
		Holder:  holderDID,
	}
}

func TestCOSEPresentation_ES256_RoundTrip(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-p256"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	pres, err := vp.NewCOSEPresentation(coseVPContents(did),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new cose presentation: %v", err)
	}

	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	if err := pres.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("verify: %v", err)
	}

	if pres.GetType() != "COSE" {
		t.Fatalf("type = %q, want COSE", pres.GetType())
	}

	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes, ok := serialized.([]byte)
	if !ok {
		t.Fatalf("serialized COSE presentation is %T, want []byte", serialized)
	}

	if len(coseBytes) < 2 || coseBytes[0] != 0xd2 {
		t.Fatalf("COSE bytes do not start with CBOR tag 18")
	}

	h, err := pres.Hash()
	if err != nil || len(h) != 64 {
		t.Fatalf("hash: %v (len %d)", err, len(h))
	}

	// Parse round trip
	parsed, err := vp.ParseCOSEPresentation(coseBytes)
	if err != nil {
		t.Fatalf("parse cose presentation: %v", err)
	}
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("verify after parse: %v", err)
	}

	// ParsePresentation auto-detection
	autoParsed, err := vp.ParsePresentation(coseBytes, vp.WithResolver(resolver))
	if err != nil {
		t.Fatalf("ParsePresentation auto-detection: %v", err)
	}
	if autoParsed.GetType() != "COSE" {
		t.Fatalf("auto-detected type = %q, want COSE", autoParsed.GetType())
	}
}

func TestCOSEPresentation_ProtectedHeader(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-header"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	pres, err := vp.NewCOSEPresentation(coseVPContents(did),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatalf("sign: %v", err)
	}

	serialized, err := pres.Serialize()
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
	if prot.ContentType != "application/vp" {
		t.Errorf("content_type = %q, want %q", prot.ContentType, "application/vp")
	}
	if prot.Typ != "application/vp+cose" {
		t.Errorf("typ = %q, want %q", prot.Typ, "application/vp+cose")
	}
	wantKid := did + "#key-1"
	if prot.Kid != wantKid {
		t.Errorf("kid = %q, want %q", prot.Kid, wantKid)
	}
}

func TestCOSEPresentation_EnvelopedCOSEVC(t *testing.T) {
	const (
		issuerDID = "did:example:cose-issuer"
		holderDID = "did:example:cose-holder"
	)

	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen issuer P-256: %v", err)
	}
	holderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen holder P-256: %v", err)
	}

	issuerVM := mustP256VM(t, issuerDID, "key-1", &issuerKey.PublicKey)
	holderVM := mustP256VM(t, holderDID, "key-1", &holderKey.PublicKey)

	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuerDID, issuerVM),
		vmpkg.NewDIDDocument(holderDID, holderVM),
	)

	issuerProv, err := signer.NewP256Provider(issuerKey)
	if err != nil {
		t.Fatalf("issuer provider: %v", err)
	}
	holderProv, err := signer.NewP256Provider(holderKey)
	if err != nil {
		t.Fatalf("holder provider: %v", err)
	}

	// 1. Create and sign a COSECredential (vc+cose)
	cred, err := vc.NewCOSECredential(vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:        "urn:uuid:cose-vc-in-vp",
		Types:     []string{"VerifiableCredential", "MembershipCredential"},
		Issuer:    issuerDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject: []vc.Subject{{
			ID:           "did:example:subject",
			CustomFields: map[string]interface{}{"memberId": "MEM-5678"},
		}},
	}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new cose cred: %v", err)
	}
	if err := cred.AddProofByProvider(issuerProv); err != nil {
		t.Fatalf("sign cred: %v", err)
	}

	// 2. Create COSEPresentation embedding the COSE credential
	vpContents := vp.PresentationContents{
		Context:               []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:                    "urn:uuid:cose-vp-with-vc",
		Types:                 []string{"VerifiablePresentation"},
		Holder:                holderDID,
		VerifiableCredentials: []vc.Credential{cred},
	}
	pres, err := vp.NewCOSEPresentation(vpContents,
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new cose pres: %v", err)
	}
	if err := pres.AddProofByProvider(holderProv); err != nil {
		t.Fatalf("sign pres: %v", err)
	}

	// 3. Verify the presentation
	if err := pres.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("verify cose presentation: %v", err)
	}

	// 4. Check enveloped format: data:application/vc+cose;base64,<b64>
	contentsJSON, err := pres.GetContents()
	if err != nil {
		t.Fatalf("get contents: %v", err)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(contentsJSON, &body); err != nil {
		t.Fatalf("unmarshal contents: %v", err)
	}

	vcs, ok := body["verifiableCredential"].([]interface{})
	if !ok || len(vcs) != 1 {
		t.Fatalf("verifiableCredential missing or invalid: %v", body["verifiableCredential"])
	}
	envMap, ok := vcs[0].(map[string]interface{})
	if !ok {
		t.Fatalf("embedded credential is not map: %T", vcs[0])
	}
	idStr, _ := envMap["id"].(string)
	if !strings.HasPrefix(idStr, "data:application/vc+cose;base64,") {
		t.Fatalf("expected enveloped URI prefix 'data:application/vc+cose;base64,', got: %s", truncate(idStr, 80))
	}

	// 5. Decode the enveloped COSE VC and verify it
	b64Part := strings.TrimPrefix(idStr, "data:application/vc+cose;base64,")
	coseVCBytes, err := base64.StdEncoding.DecodeString(b64Part)
	if err != nil {
		t.Fatalf("decode enveloped base64: %v", err)
	}
	parsedVC, err := vc.ParseCOSECredential(coseVCBytes)
	if err != nil {
		t.Fatalf("parse enveloped COSE VC: %v", err)
	}
	if err := parsedVC.Verify(vc.WithResolver(resolver)); err != nil {
		t.Fatalf("verify enveloped COSE VC: %v", err)
	}
	if got := parsedVC.ExtractField("credentialSubject.memberId"); got != "MEM-5678" {
		t.Errorf("memberId = %v, want %q", got, "MEM-5678")
	}

	// 6. Parse the full presentation via ParsePresentation auto-detection
	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	vpBytes := serialized.([]byte)
	autoParsed, err := vp.ParsePresentation(vpBytes)
	if err != nil {
		t.Fatalf("auto-parse: %v", err)
	}
	if autoParsed.GetType() != "COSE" {
		t.Fatalf("auto type = %q, want COSE", autoParsed.GetType())
	}
}

func TestCOSEPresentation_WrongKey_Rejected(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen wrong P-256: %v", err)
	}

	did := "did:example:cose-vp-wrongkey"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	wrongVM := mustP256VM(t, did, "key-1", &wrongKey.PublicKey)
	sigResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))
	wrongResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, wrongVM))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	pres, err := vp.NewCOSEPresentation(coseVPContents(did),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(sigResolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatalf("sign: %v", err)
	}

	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	vpBytes := serialized.([]byte)

	parsed, err := vp.ParseCOSEPresentation(vpBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(vp.WithResolver(wrongResolver), vp.WithExpectedDomain(testVerifierAudience)); err == nil {
		t.Fatal("expected verification to fail with wrong key")
	}
}

func TestCOSEPresentation_TamperedPayload_Rejected(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-tamper"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	pres, err := vp.NewCOSEPresentation(coseVPContents(did),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatalf("sign: %v", err)
	}

	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	vpBytes := serialized.([]byte)

	tampered := make([]byte, len(vpBytes))
	copy(tampered, vpBytes)
	mid := len(tampered) / 2
	tampered[mid] ^= 0xff

	parsed, err := vp.ParseCOSEPresentation(tampered)
	if err != nil {
		return // Tamper may break CBOR parsing, fine
	}
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err == nil {
		t.Fatal("expected verification to fail on tampered COSE presentation")
	}
}

func TestCOSEPresentation_AuthOnlyKey_ForVP_Passes(t *testing.T) {
	// B1: a VP key listed only under authentication (not assertionMethod) must
	// be ACCEPTED because VP uses authentication purpose.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-auth"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	sigResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	pres, err := vp.NewCOSEPresentation(coseVPContents(did),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(sigResolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatalf("sign: %v", err)
	}

	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	vpBytes := serialized.([]byte)

	// Verify with doc that has the key ONLY under authentication.
	authOnlyDoc := &vmpkg.DIDDocument{
		ID:                 did,
		VerificationMethod: []vmpkg.VerificationMethodEntry{vm},
		Authentication:     []string{vm.ID},
		AssertionMethod:    []string{}, // empty
	}
	authOnlyResolver := vmpkg.NewStaticResolver(authOnlyDoc)

	parsed, err := vp.ParseCOSEPresentation(vpBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(vp.WithResolver(authOnlyResolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("expected VP verification to pass with auth-only key, got: %v", err)
	}
}

func TestCOSEPresentation_AssertionOnlyKey_ForVP_Refused(t *testing.T) {
	// B1: a VP key listed only under assertionMethod (not authentication)
	// must be refused for a COSE VP.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-assert"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	sigResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	pres, err := vp.NewCOSEPresentation(coseVPContents(did),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(sigResolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatalf("sign: %v", err)
	}

	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	vpBytes := serialized.([]byte)

	// Verify with doc that has the key ONLY under assertionMethod.
	assertOnlyDoc := &vmpkg.DIDDocument{
		ID:                 did,
		VerificationMethod: []vmpkg.VerificationMethodEntry{vm},
		AssertionMethod:    []string{vm.ID},
		Authentication:     []string{}, // empty
	}
	assertOnlyResolver := vmpkg.NewStaticResolver(assertOnlyDoc)

	parsed, err := vp.ParseCOSEPresentation(vpBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = parsed.Verify(vp.WithResolver(assertOnlyResolver), vp.WithExpectedDomain(testVerifierAudience))
	if err == nil {
		t.Fatal("expected verification to fail: key is not under authentication")
	}
	if !strings.Contains(err.Error(), "authentication") {
		t.Fatalf("expected authentication error, got: %v", err)
	}
}

func TestCOSEPresentation_HardRevoked_Refused(t *testing.T) {
	// B1: keyCompromise revocation on VP key must be refused.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-revoked"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	sigResolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	pres, err := vp.NewCOSEPresentation(coseVPContents(did),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(sigResolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatalf("sign: %v", err)
	}

	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	vpBytes := serialized.([]byte)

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

	parsed, err := vp.ParseCOSEPresentation(vpBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = parsed.Verify(vp.WithResolver(revokedResolver), vp.WithExpectedDomain(testVerifierAudience))
	if err == nil {
		t.Fatal("expected VP verification to fail: key is hard-revoked")
	}
	if !errors.Is(err, vmpkg.ErrKeyRevoked) {
		t.Fatalf("expected verificationmethod.ErrKeyRevoked, got: %v", err)
	}
}

func TestCOSEPresentation_WithVCValidation_TamperedInnerVC(t *testing.T) {
	// B2: a COSE VP carrying a tampered COSE VC must fail with WithVCValidation.
	const (
		issuerDID = "did:example:cose-b2-issuer"
		holderDID = "did:example:cose-b2-holder"
	)

	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen issuer P-256: %v", err)
	}
	holderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen holder P-256: %v", err)
	}

	issuerVM := mustP256VM(t, issuerDID, "key-1", &issuerKey.PublicKey)
	holderVM := mustP256VM(t, holderDID, "key-1", &holderKey.PublicKey)

	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuerDID, issuerVM),
		vmpkg.NewDIDDocument(holderDID, holderVM),
	)

	issuerProv, err := signer.NewP256Provider(issuerKey)
	if err != nil {
		t.Fatalf("issuer provider: %v", err)
	}
	holderProv, err := signer.NewP256Provider(holderKey)
	if err != nil {
		t.Fatalf("holder provider: %v", err)
	}

	// Create and sign a COSE VC.
	cred, err := vc.NewCOSECredential(vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:        "urn:uuid:cose-b2-vc",
		Types:     []string{"VerifiableCredential"},
		Issuer:    issuerDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject:   []vc.Subject{{ID: "did:example:subject"}},
	}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new cred: %v", err)
	}
	if err := cred.AddProofByProvider(issuerProv); err != nil {
		t.Fatalf("sign cred: %v", err)
	}

	// Create VP with the good credential.
	vpWithVC := vp.PresentationContents{
		Context:               []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:                    "urn:uuid:cose-b2-vp-good",
		Types:                 []string{"VerifiablePresentation"},
		Holder:                holderDID,
		VerifiableCredentials: []vc.Credential{cred},
	}
	goodPres, err := vp.NewCOSEPresentation(vpWithVC,
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new good pres: %v", err)
	}
	if err := goodPres.AddProofByProvider(holderProv); err != nil {
		t.Fatalf("sign good pres: %v", err)
	}

	// Verify the VP proof (without VC validation) → should pass.
	goodBytes, _ := goodPres.Serialize()
	parsedGood, err := vp.ParseCOSEPresentation(goodBytes.([]byte))
	if err != nil {
		t.Fatalf("parse good: %v", err)
	}
	if err := parsedGood.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("verify good VP (no VC validation): %v", err)
	}

	// Now verify with WithVCValidation but using a wrong resolver for the VC
	// (so inner VC verification fails).
	wrongIssuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrongIssuerVM := mustP256VM(t, issuerDID, "key-1", &wrongIssuerKey.PublicKey)
	wrongResolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuerDID, wrongIssuerVM),
		vmpkg.NewDIDDocument(holderDID, holderVM),
	)
	err = parsedGood.Verify(vp.WithResolver(wrongResolver), vp.WithVCValidation(), vp.WithExpectedDomain(testVerifierAudience))
	if err == nil {
		t.Fatal("expected verification to fail: inner COSE VC should not verify with wrong issuer key")
	}

	// Also verify that WithVCValidation with correct resolver passes.
	parsedGood2, _ := vp.ParseCOSEPresentation(goodBytes.([]byte))
	if err := parsedGood2.Verify(vp.WithResolver(resolver), vp.WithVCValidation(), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("expected VP+VC validation to pass with correct resolver, got: %v", err)
	}

}

func TestCOSEPresentation_WrongChallenge_Refused(t *testing.T) {
	// S2: wrong challenge must be refused.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-challenge"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	pres, err := vp.NewCOSEPresentation(coseVPContents(did),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver),
		vp.WithChallenge("correct-nonce"), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatalf("sign: %v", err)
	}

	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	vpBytes := serialized.([]byte)

	parsed, err := vp.ParseCOSEPresentation(vpBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	// Verify with wrong challenge.
	err = parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedChallenge("wrong-nonce"), vp.WithExpectedDomain(testVerifierAudience))
	if err == nil {
		t.Fatal("expected verification to fail: wrong challenge")
	}
	if !strings.Contains(err.Error(), "nonce") && !strings.Contains(err.Error(), "challenge") {
		t.Fatalf("expected nonce/challenge error, got: %v", err)
	}

	// Verify with correct challenge → passes.
	parsed2, _ := vp.ParseCOSEPresentation(vpBytes)
	if err := parsed2.Verify(vp.WithResolver(resolver), vp.WithExpectedChallenge("correct-nonce"), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("expected verification to pass with correct challenge, got: %v", err)
	}
}

func TestCOSEPresentation_WrongDomain_Refused(t *testing.T) {
	// S2: wrong domain must be refused.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-domain"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	pres, err := vp.NewCOSEPresentation(coseVPContents(did),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver),
		vp.WithDomain("correct-domain.example.com"))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatalf("sign: %v", err)
	}

	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	vpBytes := serialized.([]byte)

	parsed, err := vp.ParseCOSEPresentation(vpBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	// Verify with wrong domain.
	err = parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain("wrong-domain.example.com"))
	if err == nil {
		t.Fatal("expected verification to fail: wrong domain")
	}

	// Verify with correct domain → passes.
	parsed2, _ := vp.ParseCOSEPresentation(vpBytes)
	if err := parsed2.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain("correct-domain.example.com")); err != nil {
		t.Fatalf("expected verification to pass with correct domain, got: %v", err)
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

// A payload whose type names a presentation and a credential has no single
// proofPurpose; the JWT route refuses it, and so does vp+cose.
func TestCOSEPresentation_TypeNamingBothKindsRefused(t *testing.T) {
	const did = "did:example:cose-vp-both-kinds"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation", "VerifiableCredential"},
		"holder":   did,
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: did + "#key-1", Typ: "application/vp+cose", Claims: &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())}}, payload, signP256COSE(key))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vp.ParseCOSEPresentation(msg); err == nil || !strings.Contains(err.Error(), "names both a credential and a presentation") {
		t.Fatalf("parse = %v, want the ambiguous type refused", err)
	}
}

func TestCOSEPresentation_RelativeKid_NoIss_Rejected(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-kid-noiss"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"id":       "urn:uuid:vp-kid-noiss-001",
		"holder":   did,
		"aud":      testVerifierAudience,
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vp",
		Kid:         "#key-1", // relative kid
		Typ:         "application/vp+cose",
		Claims:      &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())},
	}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	parsed, err := vp.ParseCOSEPresentation(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))
	if err == nil {
		t.Fatal("expected rejection: relative kid without iss")
	}
	if !strings.Contains(err.Error(), "iss") {
		t.Fatalf("expected iss-related error, got: %v", err)
	}
}

func TestCOSEPresentation_RelativeKid_MatchingIss_Accepted(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-kid-iss"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"id":       "urn:uuid:vp-kid-iss-001",
		"holder":   did,
		"aud":      testVerifierAudience,
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vp",
		Kid:         "#key-1",
		Typ:         "application/vp+cose",
		Claims:      &cose.CWTClaims{Iss: did, HasIss: true, Iat: cose.IntDate(time.Now().Unix())},
	}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	parsed, err := vp.ParseCOSEPresentation(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("expected acceptance: relative kid with matching iss, got: %v", err)
	}
}

func TestCOSEPresentation_AbsoluteKid_NoIss_Accepted(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-abs-kid"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"id":       "urn:uuid:vp-abs-kid-001",
		"holder":   did,
		"aud":      testVerifierAudience,
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vp",
		Kid:         did + "#key-1", // absolute kid
		Typ:         "application/vp+cose",
		Claims:      &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())},
	}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	parsed, err := vp.ParseCOSEPresentation(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("expected acceptance: absolute kid, got: %v", err)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func TestCOSEPresentation_RelativeKid_IssNotHolder_Rejected(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-kid-iss-mismatch"
	other := "did:example:someone-else"
	vm := mustP256VM(t, other, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"id":       "urn:uuid:vp-kid-iss-mismatch-001",
		"holder":   did,
		"aud":      testVerifierAudience,
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vp",
		Kid:         "#key-1",
		Typ:         "application/vp+cose",
		Claims:      &cose.CWTClaims{Iss: other, HasIss: true, Iat: cose.IntDate(time.Now().Unix())},
	}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	parsed, err := vp.ParseCOSEPresentation(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))
	if err == nil || !strings.Contains(err.Error(), "does not match holder") {
		t.Fatalf("Verify error = %v, want iss/holder mismatch", err)
	}
}

func TestCOSEPresentation_ExpiredExp_RejectedByVerify(t *testing.T) {
	// exp/nbf are bound to the signature per vc-jose-cose, so Verify
	// (which sets WithVerifyProof) must check them even without
	// WithCheckExpiration.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-exp"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"id":       "urn:uuid:cose-vp-exp-001",
		"holder":   did,
		"aud":      testVerifierAudience,
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vp",
		Kid:         did + "#key-1",
		Typ:         "application/vp+cose",
		Claims:      &cose.CWTClaims{Iss: did, HasIss: true, Iat: cose.IntDate(time.Now().Add(-2 * time.Hour).Unix()), Exp: cose.IntDate(time.Now().Add(-time.Hour).Unix())},
	}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	parsed, err := vp.ParseCOSEPresentation(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	err = parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))
	if err == nil {
		t.Fatal("expected Verify to reject an expired presentation (exp in the past)")
	}
	if !strings.Contains(err.Error(), "exp") {
		t.Fatalf("expected exp error, got: %v", err)
	}
}

func TestCOSEPresentation_ValidUntilPassed_CheckExpiration(t *testing.T) {
	// validUntil is a VCDM 2.0 field checked under WithCheckExpiration.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-validuntil"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context":   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":       []interface{}{"VerifiablePresentation"},
		"id":         "urn:uuid:cose-vp-validuntil-001",
		"holder":     did,
		"aud":        testVerifierAudience,
		"validFrom":  time.Now().Add(-2 * time.Hour).Format(time.RFC3339),
		"validUntil": time.Now().Add(-time.Hour).Format(time.RFC3339),
	})
	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vp",
		Kid:         did + "#key-1",
		Typ:         "application/vp+cose",
		Claims:      &cose.CWTClaims{Iss: did, HasIss: true, Iat: cose.IntDate(time.Now().Add(-2 * time.Hour).Unix())},
	}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}

	parsed, err := vp.ParseCOSEPresentation(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	// Without WithCheckExpiration, Verify passes.
	err = parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("Verify without expiration check should pass: %v", err)
	}

	// With WithCheckExpiration, it must fail.
	err = parsed.Verify(vp.WithResolver(resolver), vp.WithCheckExpiration(), vp.WithExpectedDomain(testVerifierAudience))
	if err == nil {
		t.Fatal("expected Verify+WithCheckExpiration to reject a presentation past validUntil")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expiration error, got: %v", err)
	}
}

func TestCOSEPresentation_ParsedPresentation_AddProof_Refused(t *testing.T) {
	// A parsed COSE presentation has no signing key bound. AddProofByProvider
	// must refuse it up front with a clear message.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}

	did := "did:example:cose-vp-parsed-sign"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))

	provider, err := signer.NewP256Provider(p256Key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}

	pres, err := vp.NewCOSEPresentation(coseVPContents(did),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}

	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	coseBytes := serialized.([]byte)

	parsed, err := vp.ParseCOSEPresentation(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	err = parsed.AddProofByProvider(provider, vp.WithReplaceProof())
	if err == nil {
		t.Fatal("expected AddProofByProvider to refuse a parsed presentation")
	}
	if !strings.Contains(err.Error(), "parsed") {
		t.Fatalf("expected error about parsed presentation, got: %v", err)
	}
}

func TestCOSEPresentation_MixedCaseEnvelope_WithVCValidation(t *testing.T) {
	// A COSE credential enveloped with a mixed-case data: URL prefix
	// (DATA:Application/VC+COSE;BASE64,...) must parse and verify inside
	// a COSE VP with WithVCValidation.
	const (
		issuerDID = "did:example:cose-issuer-mc"
		holderDID = "did:example:cose-holder-mc"
	)

	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen issuer P-256: %v", err)
	}
	holderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen holder P-256: %v", err)
	}

	issuerVM := mustP256VM(t, issuerDID, "key-1", &issuerKey.PublicKey)
	holderVM := mustP256VM(t, holderDID, "key-1", &holderKey.PublicKey)

	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuerDID, issuerVM),
		vmpkg.NewDIDDocument(holderDID, holderVM),
	)

	issuerProv, err := signer.NewP256Provider(issuerKey)
	if err != nil {
		t.Fatalf("issuer provider: %v", err)
	}
	// Create and sign a COSE credential.
	vcCred, err := vc.NewCOSECredential(vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:        "urn:uuid:cose-vc-mc-001",
		Types:     []string{"VerifiableCredential"},
		Issuer:    issuerDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject: []vc.Subject{{
			ID:           "did:example:subject",
			CustomFields: map[string]interface{}{"name": "Test"},
		}},
	}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new cose cred: %v", err)
	}
	if err := vcCred.AddProofByProvider(issuerProv); err != nil {
		t.Fatalf("sign cred: %v", err)
	}

	serialized, err := vcCred.Serialize()
	if err != nil {
		t.Fatalf("serialize cred: %v", err)
	}
	coseVCBytes := serialized.([]byte)
	b64 := base64.StdEncoding.EncodeToString(coseVCBytes)

	// Build a VP payload with a MIXED-CASE envelope id.
	vpPayload := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"id":       "urn:uuid:cose-vp-mc-001",
		"holder":   holderDID,
		"aud":      testVerifierAudience,
		"verifiableCredential": []interface{}{
			map[string]interface{}{
				"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
				"type":     []interface{}{"EnvelopedVerifiableCredential"},
				"id":       "DATA:Application/VC+COSE;BASE64," + b64,
			},
		},
	}
	vpPayloadJSON, err := json.Marshal(vpPayload)
	if err != nil {
		t.Fatalf("marshal VP payload: %v", err)
	}

	prot := cose.Protected{
		Alg:         cose.AlgES256,
		ContentType: "application/vp",
		Kid:         holderDID + "#key-1",
		Typ:         "application/vp+cose",
		Claims:      &cose.CWTClaims{Iss: holderDID, HasIss: true, Iat: cose.IntDate(time.Now().Unix())},
	}
	vpCoseBytes, err := cose.Sign1(prot, vpPayloadJSON, signP256COSE(holderKey))
	if err != nil {
		t.Fatalf("sign VP: %v", err)
	}

	parsed, err := vp.ParseCOSEPresentation(vpCoseBytes)
	if err != nil {
		t.Fatalf("parse VP: %v", err)
	}

	// Verify with WithVCValidation — this exercises the mixed-case envelope path.
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithVCValidation(), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("Verify+WithVCValidation with mixed-case COSE envelope: %v", err)
	}
}

// CID 1.0 §3.3, as the JWT routes check it: a holder method whose controller
// is another DID gives no key.
func TestCOSEPresentation_ForeignControllerRefused(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}
	did := "did:example:cose-vp-controller"
	vm := mustP256VM(t, did, "key-1", &key.PublicKey)
	vm.Controller = "did:example:someone-else"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}
	pres, err := vp.NewCOSEPresentation(coseVPContents(did),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Skipf("refused at build already: %v", err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}
	err = pres.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))
	if err == nil || !strings.Contains(err.Error(), "controller") {
		t.Fatalf("verify err = %v, want a controller refusal", err)
	}
}

// As for a COSE credential: a duplicate payload member is refused.
func TestCOSEPresentation_DuplicatePayloadMemberRefused(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}
	payload := []byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiablePresentation"],` +
		`"holder":"did:example:a","holder":"did:example:b"}`)
	prot := cose.Protected{Alg: -7, ContentType: "application/vp", Kid: "did:example:b#key-1", Typ: "application/vp+cose"}
	sign := func(digest []byte) ([]byte, error) {
		r, s, err := ecdsa.Sign(rand.Reader, key, digest)
		if err != nil {
			return nil, err
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig, nil
	}
	raw, err := cose.Sign1(prot, payload, sign)
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}
	if _, err := vp.ParseCOSEPresentation(raw); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("parse err = %v, want a duplicate member refusal", err)
	}
}

// VC-JOSE-COSE §4.1.2, as for credentials: iss, if present, matches holder
// whatever form the kid takes.
func TestCOSEPresentation_AbsoluteKid_IssNotHolder_Rejected(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen P-256: %v", err)
	}
	did := "did:example:cose-vp-abs-kid-iss"
	vm := mustP256VM(t, did, "key-1", &p256Key.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))
	payloadJSON, _ := json.Marshal(map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"id":       "urn:uuid:vp-abs-kid-iss-001",
		"holder":   did,
		"aud":      testVerifierAudience,
	})
	prot := cose.Protected{Alg: cose.AlgES256, ContentType: "application/vp", Kid: did + "#key-1", Typ: "application/vp+cose", Claims: &cose.CWTClaims{Iss: "did:example:someone-else", HasIss: true, Iat: cose.IntDate(time.Now().Unix())}}
	coseBytes, err := cose.Sign1(prot, payloadJSON, signP256COSE(p256Key))
	if err != nil {
		t.Fatalf("sign1: %v", err)
	}
	parsed, err := vp.ParseCOSEPresentation(coseBytes)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err == nil || !strings.Contains(err.Error(), "does not match holder") {
		t.Fatalf("Verify error = %v, want iss/holder mismatch", err)
	}
}

// cosePresentedBy signs a minimal presentation naming holder with key under kid.
func cosePresentedBy(t *testing.T, holder, kid string, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"holder":   holder,
		"aud":      testVerifierAudience,
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: kid, Typ: "application/vp+cose", Claims: &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())}}, payload, signP256COSE(key))
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// The holder twin of the credential check: answered with another DID's
// document for the holder, that DID's key must not sign for the holder.
func TestCOSEPresentation_DocumentOfAnotherDIDRefused(t *testing.T) {
	const victim, attacker = "did:example:cose-vp-victim", "did:example:cose-vp-attacker"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	attackerDoc := vmpkg.NewDIDDocument(attacker, mustP256VM(t, attacker, "key-1", &key.PublicKey))
	// Registered under the victim's DID, then given back its own id: the
	// resolver answers the victim's DID with the attacker's document.
	attackerDoc.ID = victim
	resolver := vmpkg.NewStaticResolver(attackerDoc)
	attackerDoc.ID = attacker

	msg := cosePresentedBy(t, victim, attacker+"#key-1", key)
	_, err = vp.ParseCOSEPresentation(msg, vp.WithVerifyProof(), vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience))
	if err == nil || !strings.Contains(err.Error(), "is not the DID") {
		t.Fatalf("err = %v, want the attacker's document refused for the holder's DID", err)
	}
}

// A key embedded under authentication signs the holder's presentations.
func TestCOSEPresentation_EmbeddedAuthenticationAccepted(t *testing.T) {
	const did = "did:example:cose-vp-embedded"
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
		`","authentication":[`+string(vmJSON)+`]}`), &doc); err != nil {
		t.Fatal(err)
	}

	msg := cosePresentedBy(t, did, did+"#key-e", key)
	if _, err := vp.ParseCOSEPresentation(msg, vp.WithVerifyProof(), vp.WithResolver(vmpkg.NewStaticResolver(&doc)), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("presentation signed with an embedded authentication key refused: %v", err)
	}
}

// VCDM 2.0 §4.13 lets verifiableCredential be absent; when present it MUST
// hold one or more credentials, so null and [] are refused at parse, as on
// the other routes.
func TestCOSEPresentation_EmptyCredentialListRefused(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]interface{}{"null": nil, "empty array": []interface{}{}} {
		payload, err := json.Marshal(map[string]interface{}{
			"@context":             []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			"type":                 []interface{}{"VerifiablePresentation"},
			"holder":               "did:example:empty-list",
			"verifiableCredential": value,
		})
		if err != nil {
			t.Fatal(err)
		}
		msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: "did:example:empty-list#key-1",
			Typ: "application/vp+cose"}, payload, signP256COSE(key))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := vp.ParseCOSEPresentation(msg); err == nil || !strings.Contains(err.Error(), "null or empty") {
			t.Errorf("%s: err = %v, want verifiableCredential refused", name, err)
		}
	}
}

type coseDownResolver struct{ calls int }

func (r *coseDownResolver) ResolveDocument(context.Context, string) (*vmpkg.DIDDocument, error) {
	r.calls++
	return nil, errors.New("resolver down")
}

// A presentation the parser would refuse is refused at build, before the
// holder's DID is resolved and before anything is signed: nesting past the
// JSON depth limit.
func TestCOSEPresentation_UnparsableRefusedBeforeResolving(t *testing.T) {
	deep := interface{}("leaf")
	for i := 0; i < 70; i++ {
		deep = map[string]interface{}{"n": deep}
	}
	contents := coseVPContents("did:example:cose-vp-parse-back")
	contents.CustomFields = map[string]interface{}{"deep": deep}
	r := &coseDownResolver{}
	_, err := vp.NewCOSEPresentation(contents, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(r), vp.WithDomain(testVerifierAudience))
	if err == nil || !strings.Contains(err.Error(), "cannot parse back") || r.calls != 0 {
		t.Fatalf("err = %v after %d resolver calls, want a parse-back refusal before resolving", err, r.calls)
	}
}

// The caller's checks run when the presentation is built and again once it is
// signed, as on vp+jwt: WithCheckExpiration on a presentation past its
// validUntil is refused at both calls, and the refused signing leaves nothing
// signed.
func TestCOSEPresentation_OptionsRunAtBuildAndSign(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-vp-options"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	contents := coseVPContents(did)
	contents.ValidUntil = time.Now().Add(-time.Hour)

	_, err = vp.NewCOSEPresentation(contents, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithCheckExpiration(), vp.WithDomain(testVerifierAudience))
	if err == nil || !strings.Contains(err.Error(), "check expiration") {
		t.Fatalf("build: err = %v, want the expiry check to refuse it", err)
	}

	pres, err := vp.NewCOSEPresentation(contents, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatal(err)
	}
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(provider, vp.WithCheckExpiration()); err == nil || !strings.Contains(err.Error(), "check expiration") {
		t.Fatalf("sign: err = %v, want the expiry check to refuse it", err)
	}
	if _, err := pres.Serialize(); err == nil {
		t.Fatal("a refused signing left a signed presentation")
	}
}

// WithChallenge and WithDomain passed when signing go into the signed payload
// as nonce and aud, as on vp+jwt, which the README tells holders to do. A
// signing call that fails leaves neither behind for the next call.
func TestCOSEPresentation_ChallengeAndDomainAtSigning(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-vp-sign-nonce"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	contents := coseVPContents(did)
	contents.ValidUntil = time.Now().Add(-time.Hour)
	pres, err := vp.NewCOSEPresentation(contents, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	expect := []vp.PresentationOpt{vp.WithResolver(resolver), vp.WithExpectedChallenge("n-0001"), vp.WithExpectedDomain("https://rp.example")}

	// Refused by WithCheckExpiration after signing: the nonce must not stay.
	if err := pres.AddProofByProvider(provider, vp.WithChallenge("n-0001"), vp.WithDomain("https://rp.example"), vp.WithCheckExpiration()); err == nil {
		t.Fatal("signing an expired presentation under WithCheckExpiration succeeded")
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatal(err)
	}
	raw, _ := pres.Serialize()
	parsed, err := vp.ParseCOSEPresentation(raw.([]byte))
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.Verify(expect...); err == nil || !strings.Contains(err.Error(), `nonce ""`) {
		t.Fatalf("after a failed call with WithChallenge: err = %v, want nonce \"\" refused", err)
	}

	if err := pres.AddProofByProvider(provider, vp.WithReplaceProof(), vp.WithChallenge("n-0001"), vp.WithDomain("https://rp.example")); err != nil {
		t.Fatal(err)
	}
	raw, _ = pres.Serialize()
	if parsed, err = vp.ParseCOSEPresentation(raw.([]byte)); err != nil {
		t.Fatal(err)
	}
	if err := parsed.Verify(expect...); err != nil {
		t.Fatalf("nonce and aud given at signing: %v", err)
	}
}

// RFC 9052 §4.4 signs the encoded Sig_structure, not the payload, so a COSE
// presentation has no signing input to hand to an outside signer.
func TestCOSEPresentation_NoSigningInput(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-vp-no-input"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	pres, err := vp.NewCOSEPresentation(coseVPContents(did), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatal(err)
	}
	if in, err := pres.GetSigningInput(); !errors.Is(err, errors.ErrUnsupported) || in != nil {
		t.Fatalf("GetSigningInput = %q, %v; want no bytes and errors.ErrUnsupported", in, err)
	}
	if err := pres.AddCustomProof(&dto.Proof{}); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("AddCustomProof = %v, want errors.ErrUnsupported", err)
	}
}

// Verify on a nil *COSEPresentation returns an error, as on a nil
// *COSECredential, rather than panicking.
func TestCOSEPresentation_NilVerifyRefused(t *testing.T) {
	var p *vp.COSEPresentation
	if err := p.Verify(); err == nil {
		t.Fatal("Verify on a nil presentation returned nil")
	}
}

// Serialize hands out a copy: a caller writing into it changes neither the
// presentation's Hash nor what Verify checks.
func TestCOSEPresentation_SerializeReturnsACopy(t *testing.T) {
	const did = "did:example:cose-vp-serialize-copy"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	pres, err := vp.NewCOSEPresentation(coseVPContents(did), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatal(err)
	}
	hash, err := pres.Hash()
	if err != nil {
		t.Fatal(err)
	}
	out, err := pres.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	msg := out.([]byte)
	for i := range msg {
		msg[i] ^= 0xff
	}
	if after, _ := pres.Hash(); after != hash {
		t.Fatalf("Hash changed from %s to %s after the caller wrote into Serialize's result", hash, after)
	}
	if err := pres.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("Verify after the caller wrote into Serialize's result: %v", err)
	}
}

// A vc+cose credential only travels enveloped. The VC 1.1 JWT builder, which
// carries credentials by value, refuses the SDK's own one before anything is
// signed, instead of storing its bytes where no verifier can read them back.
// The JSON builder envelopes a *vc.COSECredential
// (TestJSONPresentation_EnvelopesCOSECredential) and refuses a caller's type
// wrapping one, whose bytes are no object.
func TestCOSECredential_RefusedByValueCarryingBuilders(t *testing.T) {
	const issuerDID = "did:example:cose-by-value-issuer"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(issuerDID, mustP256VM(t, issuerDID, "key-1", &key.PublicKey)))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.NewCOSECredential(vc.CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		Types:   []string{"VerifiableCredential"},
		Issuer:  issuerDID,
		Subject: []vc.Subject{{ID: "did:example:subject"}},
	}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatal(err)
	}

	builders := map[string]func(vp.PresentationContents) error{
		"NewJWTPresentation": func(c vp.PresentationContents) error {
			_, err := vp.NewJWTPresentation(vp11(c), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
			return err
		},
		"NewJSONPresentation": func(c vp.PresentationContents) error {
			_, err := vp.NewJSONPresentation(c, vp.WithResolver(resolver))
			return err
		},
	}
	// The JSON builder envelopes by Go type and embeds objects only, so a
	// caller's type wrapping the credential is refused. The JWT builder refuses
	// *vc.COSECredential by type; a caller's type is held to its JSON form,
	// as on any other credential (TestNewJWTPresentation_CarriesStringOrObjectForms).
	creds := map[string]map[string]vc.Credential{
		"NewJWTPresentation":  {"vc+cose": cred},
		"NewJSONPresentation": {"wrapped vc+cose": wrappedCredential{cred}},
	}
	guidance := map[string]string{
		"NewJWTPresentation":  "a vc+cose credential travels enveloped, so present it with NewCOSEPresentation or NewJOSEPresentation",
		"NewJSONPresentation": "not an object; NewJSONPresentation carries a *vc.JOSECredential (vc+jwt, vc+sd-jwt) or a *vc.COSECredential (vc+cose) as an EnvelopedVerifiableCredential",
	}
	for name, build := range builders {
		for credName, c := range creds[name] {
			t.Run(name+"/"+credName, func(t *testing.T) {
				err := build(vp.PresentationContents{
					Context:               []interface{}{"https://www.w3.org/2018/credentials/v1"},
					Types:                 []string{"VerifiablePresentation"},
					Holder:                issuerDID,
					VerifiableCredentials: []vc.Credential{c},
				})
				if err == nil || !strings.Contains(err.Error(), guidance[name]) {
					t.Fatalf("%s with a %s credential: err = %v, want a refusal saying %q", name, credName, err, guidance[name])
				}
				if name == "NewJSONPresentation" && !errors.Is(err, vp.ErrCredentialNotCarried) {
					t.Fatalf("NewJSONPresentation with a %s credential: err = %v, want vp.ErrCredentialNotCarried", credName, err)
				}
			})
		}
	}

	// The enveloping builders pick the data: URL by Go type: a wrapper is
	// refused with the types they accept named.
	_, err = vp.NewCOSEPresentation(vp.PresentationContents{
		Context:               []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		Types:                 []string{"VerifiablePresentation"},
		Holder:                issuerDID,
		VerifiableCredentials: []vc.Credential{wrappedCredential{cred}},
	}, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err == nil || !strings.Contains(err.Error(), "carries only *vc.JOSECredential (vc+jwt, vc+sd-jwt) and *vc.COSECredential (vc+cose)") {
		t.Fatalf("NewCOSEPresentation with a wrapped credential: err = %v, want the accepted types named", err)
	}
}

// wrappedCredential is a caller's type embedding a credential.
type wrappedCredential struct{ vc.Credential }

// shapedCredential returns out from Serialize: a caller's credential type
// whose serialized form is not one of the SDK's own Go types.
type shapedCredential struct {
	vc.Credential
	out interface{}
}

func (c shapedCredential) Serialize() (interface{}, error) { return c.out, nil }

type namedToken string

// textToken is a byte slice that marshals itself as text, so JSON writes it as
// the string it holds rather than as base64.
type textToken []byte

func (t textToken) MarshalText() ([]byte, error) { return t, nil }

// byValueShapes signs a VC 1.1 JWT credential and returns it with its token,
// its contents as a map, and the resolver holding the issuer's and holder's
// keys (key-1 of each).
func byValueShapes(t *testing.T) (cred *vc.JWTCredential, token string, contents map[string]interface{}, holderDID string, holder signer.SignerProvider, resolver *vmpkg.StaticResolver) {
	t.Helper()
	const issuerDID = "did:example:by-value-issuer"
	holderDID = "did:example:by-value-holder"
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver = vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuerDID, mustP256VM(t, issuerDID, "key-1", &issuerKey.PublicKey)),
		vmpkg.NewDIDDocument(holderDID, mustP256VM(t, holderDID, "key-1", &holderKey.PublicKey)))
	issuer, err := signer.NewP256Provider(issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	if holder, err = signer.NewP256Provider(holderKey); err != nil {
		t.Fatal(err)
	}
	cred, err = vc.NewJWTCredential(vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/2018/credentials/v1"},
		Types:     []string{"VerifiableCredential"},
		Issuer:    issuerDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject:   []vc.Subject{{ID: "did:example:subject"}},
	}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(issuer); err != nil {
		t.Fatal(err)
	}
	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	token = serialized.(string)
	raw, err := cred.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &contents); err != nil {
		t.Fatal(err)
	}
	return cred, token, contents, holderDID, holder, resolver
}

// A VC 1.1 presentation carries a credential as a token string or a JSON
// object. The JWT builder accepts every Go value whose JSON form is one of
// the two, as it did before vc+cose existed, and signs the entry as that
// form. A token entry is the credential's own JWT, so the presentation
// verifies with it. A caller's []byte is a base64 string in JSON, so it is
// carried as one, as before; for that row the test checks only the signed
// entry, since the string is not the token.
func TestNewJWTPresentation_CarriesStringOrObjectForms(t *testing.T) {
	cred, token, contents, holderDID, holder, resolver := byValueShapes(t)
	quoted, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		out  interface{}
		want interface{} // the entry as the signed payload holds it
	}{
		{"*string", &token, token},
		{"named string", namedToken(token), token},
		{"json.RawMessage", json.RawMessage(quoted), token},
		{"encoding.TextMarshaler bytes", textToken(token), token},
		{"vc.CredentialData", vc.CredentialData(contents), contents},
		{"[]byte", []byte(token), base64.StdEncoding.EncodeToString([]byte(token))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pres, err := vp.NewJWTPresentation(vp.PresentationContents{
				Context:               []interface{}{"https://www.w3.org/2018/credentials/v1"},
				Types:                 []string{"VerifiablePresentation"},
				Holder:                holderDID,
				VerifiableCredentials: []vc.Credential{shapedCredential{cred, tc.out}},
			}, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
			if err != nil {
				t.Fatalf("NewJWTPresentation: %v", err)
			}
			if err := pres.AddProofByProvider(holder); err != nil {
				t.Fatalf("AddProofByProvider: %v", err)
			}
			serialized, err := pres.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			parts := strings.Split(serialized.(string), ".")
			payload, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatal(err)
			}
			var claims struct {
				VP struct {
					VerifiableCredential []json.RawMessage `json:"verifiableCredential"`
				} `json:"vp"`
			}
			if err := json.Unmarshal(payload, &claims); err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(tc.want)
			if err != nil {
				t.Fatal(err)
			}
			if got := claims.VP.VerifiableCredential; len(got) != 1 || string(got[0]) != string(want) {
				t.Fatalf("vp.verifiableCredential = %s, want [%s]", got, want)
			}
			if entry, _ := tc.want.(string); entry != token {
				return // only the credential's own token carries a proof to verify
			}
			parsed, err := vp.ParsePresentation([]byte(serialized.(string)))
			if err != nil {
				t.Fatalf("ParsePresentation: %v", err)
			}
			if err := parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

// numberCredential is a credential whose Serialize returns a number.
const numberCredential = 42

// The JWT builder refuses a value whose JSON form is neither a string nor an
// object. Each would be signed into a presentation no verifier reads back.
func TestNewJWTPresentation_RefusesOtherForms(t *testing.T) {
	cred, token, _, holderDID, _, resolver := byValueShapes(t)
	for _, tc := range []struct {
		name string
		out  interface{}
		want string
	}{
		{"nil", nil, "JSON null"},
		{"nil *string", (*string)(nil), "JSON null"},
		{"nil map", map[string]interface{}(nil), "JSON null"},
		{"nil []byte", []byte(nil), "JSON null"},
		{"*[]byte to nil", new([]byte), "JSON null"},
		{"array", []interface{}{token}, "JSON array"},
		{"number", numberCredential, "JSON number"},
		{"bool", true, "JSON boolean"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := vp.NewJWTPresentation(vp.PresentationContents{
				Context:               []interface{}{"https://www.w3.org/2018/credentials/v1"},
				Types:                 []string{"VerifiablePresentation"},
				Holder:                holderDID,
				VerifiableCredentials: []vc.Credential{shapedCredential{cred, tc.out}},
			}, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "token string or a JSON object") {
				t.Fatalf("err = %v, want a refusal naming %q", err, tc.want)
			}
		})
	}
}

// A JSON presentation embeds objects only (VCDM 2.0 §4.13). Every credential
// whose serialized form is not the SDK's object type is refused with
// vp.ErrCredentialNotCarried, whatever its shape, so a caller can test for it.
func TestNewJSONPresentation_RefusalIsErrCredentialNotCarried(t *testing.T) {
	cred, token, contents, holderDID, _, resolver := byValueShapes(t)
	quoted, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]vc.Credential{
		"JWT credential":    cred,
		"wrapped JWT":       wrappedCredential{cred},
		"*string":           shapedCredential{cred, &token},
		"named string":      shapedCredential{cred, namedToken(token)},
		"json.RawMessage":   shapedCredential{cred, json.RawMessage(quoted)},
		"[]byte":            shapedCredential{cred, []byte(token)},
		"vc.CredentialData": shapedCredential{cred, vc.CredentialData(contents)},
		"array":             shapedCredential{cred, []interface{}{token}},
		"nil":               shapedCredential{cred, nil},
		"nil map":           shapedCredential{cred, map[string]interface{}(nil)},
		"number":            shapedCredential{cred, numberCredential},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := vp.NewJSONPresentation(vp.PresentationContents{
				Context:               []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
				Types:                 []string{"VerifiablePresentation"},
				Holder:                holderDID,
				VerifiableCredentials: []vc.Credential{c},
			}, vp.WithResolver(resolver))
			if !errors.Is(err, vp.ErrCredentialNotCarried) {
				t.Fatalf("err = %v, want vp.ErrCredentialNotCarried", err)
			}
		})
	}
}

// changingCredential encodes as an object the first time and as an array
// every time after.
type changingCredential struct{ calls *int }

func (c changingCredential) MarshalJSON() ([]byte, error) {
	*c.calls++
	if *c.calls == 1 {
		return []byte(`{"id":"urn:uuid:first"}`), nil
	}
	return []byte(`["urn:uuid:later"]`), nil
}

// What the JWT builder checks is what it signs: a value is encoded once, and
// that encoding is the entry, however its MarshalJSON answers a second time.
func TestNewJWTPresentation_SignsTheEncodingItChecked(t *testing.T) {
	cred, _, _, holderDID, holder, resolver := byValueShapes(t)
	calls := 0
	pres, err := vp.NewJWTPresentation(vp.PresentationContents{
		Context:               []interface{}{"https://www.w3.org/2018/credentials/v1"},
		Types:                 []string{"VerifiablePresentation"},
		Holder:                holderDID,
		VerifiableCredentials: []vc.Credential{shapedCredential{cred, changingCredential{&calls}}},
	}, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("NewJWTPresentation: %v", err)
	}
	if err := pres.AddProofByProvider(holder); err != nil {
		t.Fatalf("AddProofByProvider: %v", err)
	}
	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(serialized.(string), ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	if want := `"verifiableCredential":[{"id":"urn:uuid:first"}]`; !strings.Contains(string(payload), want) {
		t.Fatalf("signed payload %s, want it to hold %s", payload, want)
	}
}

// The vp+jwt and vp+cose builders check the presentation's own context and
// type before they carry its credentials, as they did before credentials were
// carried by a carrier: a presentation of the wrong type that also holds a
// credential they cannot carry is refused for its type.
func TestEnvelopingBuilders_CheckPresentationTypeFirst(t *testing.T) {
	const holderDID = "did:example:type-first-holder"
	resolver := vmpkg.NewStaticResolver()
	contents := vp.PresentationContents{
		Context:               []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		Types:                 []string{"NotAPresentation"},
		Holder:                holderDID,
		VerifiableCredentials: []vc.Credential{wrappedCredential{}},
	}
	for name, build := range map[string]func() error{
		"NewJOSEPresentation": func() error {
			_, err := vp.NewJOSEPresentation(contents, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
			return err
		},
		"NewCOSEPresentation": func() error {
			_, err := vp.NewCOSEPresentation(contents, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := build(); err == nil || !strings.Contains(err.Error(), "presentation type must include VerifiablePresentation") {
				t.Fatalf("err = %v, want the presentation-type refusal", err)
			}
		})
	}
}

// VC-JOSE-COSE §3.3.2 secures a presentation whose credentials are
// enveloped: "Verifiable Credentials secured in verifiable presentations MUST
// use the Enveloped Verifiable Credential type". A bare credential object, or
// a bare token string, in a vp+cose is refused at parse.
func TestCOSEPresentation_BareCredentialRefused(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bare := map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            "did:example:issuer",
		"credentialSubject": map[string]interface{}{"id": "did:example:bare-holder"},
	}
	for name, value := range map[string]interface{}{
		"object":          bare,
		"object in array": []interface{}{bare},
		"token string":    "eyJhbGciOiJFUzI1NiJ9.e30.c2ln",
	} {
		payload, err := json.Marshal(map[string]interface{}{
			"@context":             []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			"type":                 []interface{}{"VerifiablePresentation"},
			"holder":               "did:example:bare-holder",
			"verifiableCredential": value,
		})
		if err != nil {
			t.Fatal(err)
		}
		msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: "did:example:bare-holder#key-1",
			Typ: "application/vp+cose"}, payload, signP256COSE(key))
		if err != nil {
			t.Fatal(err)
		}
		const want = "credential at index 0 must be an EnvelopedVerifiableCredential; a vp+cose carries credentials enveloped, not bare"
		if _, err := vp.ParseCOSEPresentation(msg); !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", name, err, want)
		}
	}
}

// As for vc+cose: without WithChallenge or WithDomain the vp+cose builder
// signs the presentation as built, and the signing time goes in the CWT
// Claims header (RFC 9597 §2) as iat.
func TestCOSEPresentation_PayloadUntouched_IatInHeader(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-vp-cwt"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	pres, err := vp.NewCOSEPresentation(coseVPContents(did), vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	built, err := pres.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now().Unix()
	if err := pres.AddProofByProvider(provider); err != nil {
		t.Fatalf("add proof: %v", err)
	}
	after := time.Now().Unix()
	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cose.Parse1(serialized.([]byte))
	if err != nil {
		t.Fatalf("Parse1: %v", err)
	}
	if string(msg.Payload) != string(built) {
		t.Fatalf("signed payload differs from the built contents:\n got %s\nwant %s", msg.Payload, built)
	}
	if c := msg.Protected.Claims; c == nil {
		t.Fatal("protected header has no CWT Claims (label 15)")
	} else if iat, ok := c.Iat.Value().(int64); !ok || iat < before || iat > after {
		t.Fatalf("CWT iat = %#v, want an integer in [%d, %d]", c.Iat.Value(), before, after)
	}
	parsed, err := vp.ParseCOSEPresentation(serialized.([]byte))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got, _ := parsed.GetContents(); string(got) != string(built) {
		t.Fatalf("parsed contents differ from the built contents:\n got %s\nwant %s", got, built)
	}
	// Signed without WithDomain, the payload has no aud: a verifier that names
	// itself refuses it, and one that names nobody reads it.
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); !errors.Is(err, vp.ErrDomainMismatch) {
		t.Fatalf("verify with an expected domain: err = %v, want ErrDomainMismatch", err)
	}
	if err := parsed.Verify(vp.WithResolver(resolver)); err != nil {
		t.Fatalf("verify without an expected domain: %v", err)
	}
}

// A zero COSEPresentation holds no message: Verify says so in the words
// Serialize and Hash use, not with an empty kind.
func TestCOSEPresentation_ZeroValueVerify(t *testing.T) {
	err := (&vp.COSEPresentation{}).Verify()
	if err == nil || err.Error() != "presentation must be signed before verifying" {
		t.Fatalf("err = %v", err)
	}
}
