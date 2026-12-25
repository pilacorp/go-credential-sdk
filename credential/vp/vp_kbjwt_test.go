package vp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose/jwk"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	josesdjwt "github.com/pilacorp/go-credential-sdk/jose/sdjwt"
)

// vpKBJWTFixture creates a signed vp+sd-jwt with a KB-JWT attached. The
// presentation's payload carries cnf.jwk so the KB-JWT verifier can find the
// holder's key. Returns the full token (SD-JWT+KB) and a resolver.
func vpKBJWTFixture(t *testing.T, audience, nonce string) (token string, resolver vmpkg.ResolverProvider) {
	t.Helper()

	// Issuer key and document
	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen issuer key: %v", err)
	}
	const issuerDID = "did:example:vp-kb-issuer"
	issuerVM, _ := vmpkg.NewP256VM(issuerDID, "key-1", &issuerPriv.PublicKey)
	issuerDoc := vmpkg.NewDIDDocument(issuerDID, issuerVM)
	issuerProv, _ := signer.NewP256Provider(issuerPriv)

	// Holder key and document
	holderPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen holder key: %v", err)
	}
	const holderDID = "did:example:vp-kb-holder"
	holderVM, _ := vmpkg.NewP256VM(holderDID, "key-1", &holderPriv.PublicKey)
	holderDoc := vmpkg.NewDIDDocument(holderDID, holderVM)
	resolver = vmpkg.NewStaticResolver(issuerDoc, holderDoc)
	holderProv, _ := signer.NewP256Provider(holderPriv)

	// Issue a plain vc+jwt for the holder.
	credContents := vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:        "urn:uuid:vp-kb-cred-1",
		Types:     []string{"VerifiableCredential"},
		Issuer:    issuerDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject: []vc.Subject{{
			ID:           holderDID,
			CustomFields: map[string]interface{}{"name": "Alice"},
		}},
	}
	cred, err := vc.NewJOSECredential(credContents,
		vc.WithVerificationMethodKey("key-1"),
		vc.WithResolver(resolver),
	)
	if err != nil {
		t.Fatalf("NewJOSECredential: %v", err)
	}
	if err := cred.AddProofByProvider(issuerProv); err != nil {
		t.Fatalf("sign cred: %v", err)
	}

	// Build a vp+sd-jwt with a custom disclosable claim and cnf.jwk for KB-JWT.
	cnfJWK := testECPublicKeyToJWK(t, &holderPriv.PublicKey)
	vpContents := vp.PresentationContents{
		Context:               []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:                    "urn:uuid:vp-kb-001",
		Types:                 []string{"VerifiablePresentation"},
		Holder:                holderDID,
		VerifiableCredentials: []vc.Credential{cred},
		CustomFields: map[string]interface{}{
			"termsOfAgreement": map[string]interface{}{
				"type":        "ConsentReceipt",
				"consentedTo": "data-sharing-policy-v2",
			},
			"cnf": map[string]interface{}{"jwk": cnfJWK},
		},
	}
	pres, err := vp.NewJOSEPresentation(vpContents,
		vp.WithSDSelectivePaths([]string{"termsOfAgreement.consentedTo"}),
		vp.WithVerificationMethodKey("key-1"),
		vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience),
	)
	if err != nil {
		t.Fatalf("NewJOSEPresentation: %v", err)
	}
	if err := pres.AddProofByProvider(holderProv, vp.WithResolver(resolver)); err != nil {
		t.Fatalf("sign vp: %v", err)
	}

	// Present with all disclosures to get the SD-JWT presentation string.
	disclosures, err := pres.DecodedDisclosures()
	if err != nil {
		t.Fatalf("DecodedDisclosures: %v", err)
	}
	selected := make([]string, len(disclosures))
	for i, d := range disclosures {
		selected[i] = d.Disclosure
	}
	presented, err := pres.Present(selected)
	if err != nil {
		t.Fatalf("Present: %v", err)
	}
	ser, err := presented.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	sdJWTPresentation := ser.(string)

	// Build KB-JWT signed by the holder's key.
	holderSigner, err := jws.PrivateKeySigner(holderPriv)
	if err != nil {
		t.Fatalf("PrivateKeySigner: %v", err)
	}
	sdHash := josesdjwt.SDHash(sdJWTPresentation)
	kbToken, err := josesdjwt.NewKBJWT(context.Background(), holderSigner, &holderPriv.PublicKey, josesdjwt.KBClaims{
		Audience: audience,
		Nonce:    nonce,
		IssuedAt: time.Now(),
		SDHash:   sdHash,
	})
	if err != nil {
		t.Fatalf("NewKBJWT: %v", err)
	}

	token = sdJWTPresentation + kbToken
	return token, resolver
}

func testECPublicKeyToJWK(t *testing.T, pub *ecdsa.PublicKey) map[string]interface{} {
	t.Helper()
	m, err := jwk.FromPublicKey(pub)
	if err != nil {
		t.Fatalf("jwk.FromPublicKey: %v", err)
	}
	return m
}

// F2a: a VP bound to a holder key (cnf) parses without a policy; Verify refuses
// it until the verifier decides on key binding (RFC 9901 §9.5), leaves its
// KB-JWT unchecked under WithKBJWTNotRequired and checks it under WithKBJWT.
func TestVPKBJWT_BoundPresentationNeedsADecision(t *testing.T) {
	token, resolver := vpKBJWTFixture(t, "verifier-1", "nonce-1")

	parsed, err := vp.ParseJOSEPresentation(token, vp.WithResolver(resolver))
	if err != nil {
		t.Fatalf("parse without WithKBJWT: %v", err)
	}
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); !errors.Is(err, vp.ErrKeyBinding) {
		t.Fatalf("Verify() undecided = %v, want ErrKeyBinding", err)
	}
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience), vp.WithKBJWTNotRequired()); err != nil {
		t.Fatalf("Verify(WithKBJWTNotRequired) = %v, want the KB-JWT left unchecked", err)
	}
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithKBJWT("verifier-1", "nonce-1"), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("Verify(WithKBJWT) after parse: %v", err)
	}
	if _, err := vp.ParseJOSEPresentation(token, vp.WithResolver(resolver), vp.WithVerifyProof(), vp.WithExpectedDomain(testVerifierAudience)); !errors.Is(err, vp.ErrKeyBinding) {
		t.Fatalf("parse with WithVerifyProof, undecided = %v, want ErrKeyBinding", err)
	}
}

// Any cnf in the signed payload binds the presentation. One that was concealed
// and left out cannot be seen: only WithKBJWT refuses that presentation.
func TestVPKBJWT_UnreadableCNF(t *testing.T) {
	k := newAudKey(t, "did:example:vp-kb-unreadable")
	resolver := vmpkg.NewStaticResolver(k.doc)
	holder, err := jws.PrivateKeySigner(k.priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, member string
		value        interface{}
		undecided    error
	}{
		{"null", "cnf", nil, vp.ErrKeyBinding},
		{"a string", "cnf", "x", vp.ErrKeyBinding},
		{"concealed, undisclosed", "_sd", []interface{}{josesdjwt.SDHash("a disclosure of cnf")}, nil},
	} {
		token := confSignJWS(t, k, "vp+sd-jwt", map[string]interface{}{
			"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"}, "type": []interface{}{"VerifiablePresentation"},
			"holder": k.did, "aud": testVerifierAudience, "nbf": 1700000000, "exp": 4000000000, "_sd_alg": "sha-256", tc.member: tc.value,
		}) + "~"
		kb, err := josesdjwt.NewKBJWT(context.Background(), holder, &k.priv.PublicKey, josesdjwt.KBClaims{Audience: "v", Nonce: "n", IssuedAt: time.Now(), SDHash: josesdjwt.SDHash(token)})
		if err != nil {
			t.Fatal(err)
		}
		for form, raw := range map[string]string{"bare": token, "with KB-JWT": token + kb} {
			verify := func(opt ...vp.PresentationOpt) error {
				_, err := vp.ParsePresentation([]byte(raw), append(opt, vp.WithResolver(resolver), vp.WithVerifyProof(), vp.WithExpectedDomain(testVerifierAudience), vp.WithSkipVCValidation())...)
				return err
			}
			if err := verify(); !errors.Is(err, tc.undecided) {
				t.Errorf("%s, %s, undecided: err = %v, want %v", tc.name, form, err, tc.undecided)
			}
			if err := verify(vp.WithKBJWT("v", "n")); !errors.Is(err, vp.ErrKeyBinding) {
				t.Errorf("%s, %s, WithKBJWT: err = %v, want ErrKeyBinding", tc.name, form, err)
			}
		}
	}
}

// F2b: VP with KB-JWT and policy with valid audience/nonce → accepted.
func TestVPKBJWT_ValidWithPolicy(t *testing.T) {
	token, resolver := vpKBJWTFixture(t, "verifier-1", "nonce-1")

	// The verifier's policy goes with the parse (RFC 9901 §7.3 step 1).
	_, err := vp.ParseJOSEPresentation(token,
		vp.WithResolver(resolver),
		vp.WithKBJWT("verifier-1", "nonce-1"), vp.WithExpectedDomain(testVerifierAudience),
	)
	if err != nil {
		t.Fatalf("Verify with valid KB-JWT: %v", err)
	}
}

// F2c: VP with KB-JWT and wrong nonce → rejected.
func TestVPKBJWT_WrongNonce(t *testing.T) {
	token, resolver := vpKBJWTFixture(t, "verifier-1", "correct-nonce")

	// The verifier's policy goes with the parse (RFC 9901 §7.3 step 1).
	_, err := vp.ParseJOSEPresentation(token,
		vp.WithResolver(resolver),
		vp.WithKBJWT("verifier-1", "wrong-nonce"), vp.WithExpectedDomain(testVerifierAudience),
	)
	if err == nil {
		t.Fatal("expected nonce mismatch error")
	}
	if !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("error should mention nonce: %v", err)
	}
}

// F2d: VP with KB-JWT and wrong audience → rejected.
func TestVPKBJWT_WrongAudience(t *testing.T) {
	token, resolver := vpKBJWTFixture(t, "verifier-1", "nonce-1")

	// The verifier's policy goes with the parse (RFC 9901 §7.3 step 1).
	_, err := vp.ParseJOSEPresentation(token,
		vp.WithResolver(resolver),
		vp.WithKBJWT("verifier-2", "nonce-1"), vp.WithExpectedDomain(testVerifierAudience),
	)
	if err == nil {
		t.Fatal("expected aud mismatch error")
	}
	if !strings.Contains(err.Error(), "aud") {
		t.Fatalf("error should mention aud: %v", err)
	}
}

// F2e: VP with policy requiring KB-JWT but no KB-JWT present → rejected.
func TestVPKBJWT_MissingKBJWT(t *testing.T) {
	// vpSDJWTFixture creates a VP without KB-JWT.
	token, _, resolver := vpSDJWTFixture(t)

	// The verifier's policy goes with the parse (RFC 9901 §7.3 step 1).
	_, err := vp.ParseJOSEPresentation(token,
		vp.WithResolver(resolver),
		vp.WithKBJWT("verifier-1", "nonce-1"), vp.WithExpectedDomain(testVerifierAudience),
	)
	if err == nil {
		t.Fatal("expected error for missing KB-JWT")
	}
	if !errors.Is(err, vp.ErrKeyBinding) || !strings.Contains(err.Error(), "carries none") {
		t.Fatalf("want ErrKeyBinding for a missing KB-JWT, got %v", err)
	}
}

// F2f: VP with KB-JWT whose sd_hash is wrong → rejected.
func TestVPKBJWT_WrongSDHash(t *testing.T) {
	token, resolver := vpKBJWTFixture(t, "verifier-1", "nonce-1")

	// Tamper with the token to change the SD-JWT part while keeping the same
	// KB-JWT. Remove a disclosure so sd_hash no longer matches.
	lastTilde := strings.LastIndex(token, "~")
	if lastTilde < 0 {
		t.Fatal("expected ~ in token")
	}
	kbPart := token[lastTilde+1:]
	sdPart := token[:lastTilde+1] // includes the trailing ~

	// Find the first disclosure ~ and remove it.
	firstDiscIdx := strings.Index(sdPart, "~")
	if firstDiscIdx < 0 {
		t.Fatal("no disclosures found")
	}
	secondDiscIdx := strings.Index(sdPart[firstDiscIdx+1:], "~")
	if secondDiscIdx < 0 {
		t.Fatal("only one ~ segment")
	}
	// Remove the first disclosure segment.
	tamperedSD := sdPart[:firstDiscIdx+1] + sdPart[firstDiscIdx+1+secondDiscIdx+1:]
	tamperedToken := tamperedSD + kbPart

	_, err := vp.ParseJOSEPresentation(tamperedToken,
		vp.WithResolver(resolver),
		vp.WithKBJWT("verifier-1", "nonce-1"), vp.WithExpectedDomain(testVerifierAudience),
	)
	if err == nil {
		t.Fatal("expected sd_hash mismatch error")
	}
	if !strings.Contains(err.Error(), "sd_hash") {
		t.Fatalf("error should mention sd_hash: %v", err)
	}
}

// F2g: WithKBJWT("", "nonce") must be refused — empty audience silently
// disables the requirement.
func TestVPKBJWT_EmptyAudienceRefused(t *testing.T) {
	token, resolver := vpKBJWTFixture(t, "verifier-1", "nonce-1")

	// The verifier's policy goes with the parse (RFC 9901 §7.3 step 1).
	_, err := vp.ParseJOSEPresentation(token,
		vp.WithResolver(resolver),
		vp.WithKBJWT("", "nonce-1"), vp.WithExpectedDomain(testVerifierAudience),
	)
	if err == nil {
		t.Fatal("expected error for empty audience")
	}
	if !strings.Contains(err.Error(), "audience") && !strings.Contains(err.Error(), "non-empty") {
		t.Fatalf("error should mention audience: %v", err)
	}
}

// F2h: WithKBJWT("aud", "") must be refused — empty nonce.
func TestVPKBJWT_EmptyNonceRefused(t *testing.T) {
	token, resolver := vpKBJWTFixture(t, "verifier-1", "nonce-1")

	// The verifier's policy goes with the parse (RFC 9901 §7.3 step 1).
	_, err := vp.ParseJOSEPresentation(token,
		vp.WithResolver(resolver),
		vp.WithKBJWT("verifier-1", ""), vp.WithExpectedDomain(testVerifierAudience),
	)
	if err == nil {
		t.Fatal("expected error for empty nonce")
	}
	if !strings.Contains(err.Error(), "nonce") && !strings.Contains(err.Error(), "non-empty") {
		t.Fatalf("error should mention nonce: %v", err)
	}
}

// F2i: WithKBJWT("", "nonce") on a VP without KB-JWT must NOT verify — the
// empty audience must not silently disable the requirement.
func TestVPKBJWT_EmptyAudienceDoesNotSkipRequirement(t *testing.T) {
	token, _, resolver := vpSDJWTFixture(t)

	// The verifier's policy goes with the parse (RFC 9901 §7.3 step 1).
	_, err := vp.ParseJOSEPresentation(token,
		vp.WithResolver(resolver),
		vp.WithKBJWT("", "nonce-1"), vp.WithExpectedDomain(testVerifierAudience),
	)
	if err == nil {
		t.Fatal("expected error: WithKBJWT(\"\", \"nonce\") must not silently verify without KB-JWT")
	}
}

// Hash of a vp+sd-jwt is the SHA-256 of the SD-JWT without its KB-JWT, so the
// same presentation hashes the same with and without one.
func TestVPKBJWT_HashLeavesOutKBJWT(t *testing.T) {
	token, _ := vpKBJWTFixture(t, "verifier-1", "nonce-1")
	sdJWT := token[:strings.LastIndexByte(token, '~')+1]
	sum := sha256.Sum256([]byte(sdJWT))
	want := hex.EncodeToString(sum[:])

	for name, raw := range map[string]string{"with KB-JWT": token, "without KB-JWT": sdJWT} {
		parsed, err := vp.ParseJOSEPresentation(raw)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		got, err := parsed.Hash()
		if err != nil {
			t.Fatalf("%s: Hash: %v", name, err)
		}
		if got != want {
			t.Errorf("%s: Hash = %s, want %s", name, got, want)
		}
	}
}

// A holder never presents an SD-JWT+KB again (RFC 9901 §7.2).
func TestVPKBJWT_PresentRefusesSDJWTPlusKB(t *testing.T) {
	token, _ := vpKBJWTFixture(t, "verifier-1", "nonce-1")
	parsed, err := vp.ParseJOSEPresentation(token)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, err := parsed.Present(nil); err == nil || !strings.Contains(err.Error(), "already carries a key binding JWT") {
		t.Fatalf("Present err = %v, want the SD-JWT+KB refused", err)
	}
}
