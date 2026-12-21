package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// vpSDJWTFixture creates a signed vp+sd-jwt with a custom claim made
// selectively disclosable, carrying one enveloped vc+jwt credential.
func vpSDJWTFixture(t *testing.T) (token string, holderDID string, resolver vmpkg.ResolverProvider) {
	t.Helper()

	// Issuer signs a plain vc+jwt for the holder to present.
	issuerPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen issuer key: %v", err)
	}
	const issuerDID = "did:example:vp-sd-issuer"
	issuerVM, _ := vmpkg.NewP256VM(issuerDID, "key-1", &issuerPriv.PublicKey)
	issuerDoc := vmpkg.NewDIDDocument(issuerDID, issuerVM)
	issuerResolver := vmpkg.NewStaticResolver(issuerDoc)
	issuerProv, _ := signer.NewP256Provider(issuerPriv)

	credContents := vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:        "urn:uuid:vp-sd-cred-1",
		Types:     []string{"VerifiableCredential"},
		Issuer:    issuerDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject: []vc.Subject{{
			ID:           "did:example:vp-sd-holder",
			CustomFields: map[string]interface{}{"name": "Alice"},
		}},
	}
	cred, err := vc.NewJOSECredential(credContents,
		vc.WithVerificationMethodKey("key-1"),
		vc.WithResolver(issuerResolver),
	)
	if err != nil {
		t.Fatalf("NewJOSECredential: %v", err)
	}
	if err := cred.AddProofByProvider(issuerProv); err != nil {
		t.Fatalf("sign cred: %v", err)
	}

	// Holder creates a vp+sd-jwt with a custom disclosable claim.
	holderPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen holder key: %v", err)
	}
	holderDID = "did:example:vp-sd-holder"
	holderVM, _ := vmpkg.NewP256VM(holderDID, "key-1", &holderPriv.PublicKey)
	combinedDoc := vmpkg.NewDIDDocument(holderDID, holderVM)
	// Resolver sees both issuer and holder.
	resolver = vmpkg.NewStaticResolver(issuerDoc, combinedDoc)
	holderProv, _ := signer.NewP256Provider(holderPriv)

	vpContents := vp.PresentationContents{
		Context:               []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:                    "urn:uuid:vp-sd-001",
		Types:                 []string{"VerifiablePresentation"},
		Holder:                holderDID,
		VerifiableCredentials: []vc.Credential{cred},
		CustomFields: map[string]interface{}{
			"termsOfAgreement": map[string]interface{}{
				"type":        "ConsentReceipt",
				"agreedAt":    "2024-06-01T12:00:00Z",
				"consentedTo": "data-sharing-policy-v2",
			},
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

	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	token = serialized.(string)
	return token, holderDID, resolver
}

// TC-C05: Issue vp+sd-jwt, sign, serialize, re-parse, verify -- round trip.
func TestVPSDJWT_RoundTrip(t *testing.T) {
	token, _, resolver := vpSDJWTFixture(t)

	// The token must be an SD-JWT (contains ~).
	if !strings.Contains(token, "~") {
		t.Fatal("expected SD-JWT format with ~ separator")
	}

	// Header typ must be vp+sd-jwt.
	headerB64 := strings.Split(token, ".")[0]
	raw, err := base64.RawURLEncoding.DecodeString(headerB64)
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var header struct {
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatalf("unmarshal header: %v", err)
	}
	if header.Typ != "vp+sd-jwt" {
		t.Fatalf("typ = %q, want vp+sd-jwt", header.Typ)
	}

	// Parse and verify.
	parsed, err := vp.ParseJOSEPresentation(token)
	if err != nil {
		t.Fatalf("ParseJOSEPresentation: %v", err)
	}
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// The reconstructed payload should contain the disclosed claim.
	contents, err := parsed.GetContents()
	if err != nil {
		t.Fatalf("GetContents: %v", err)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(contents, &payload); err != nil {
		t.Fatalf("unmarshal contents: %v", err)
	}

	toa, ok := payload["termsOfAgreement"].(map[string]interface{})
	if !ok {
		t.Fatal("termsOfAgreement missing from reconstructed payload")
	}
	if toa["consentedTo"] != "data-sharing-policy-v2" {
		t.Fatalf("consentedTo = %v, want data-sharing-policy-v2", toa["consentedTo"])
	}
}

// TC-C05b: vp+sd-jwt can also be parsed through the generic ParsePresentation.
func TestVPSDJWT_ParsePresentation(t *testing.T) {
	token, _, resolver := vpSDJWTFixture(t)

	parsed, err := vp.ParsePresentation([]byte(token))
	if err != nil {
		t.Fatalf("ParsePresentation: %v", err)
	}
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// TC-C05c: Holder can present a subset of disclosures.
func TestVPSDJWT_SelectivePresent(t *testing.T) {
	token, _, resolver := vpSDJWTFixture(t)

	pres, err := vp.ParseJOSEPresentation(token)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	// Present with no disclosures (withhold all).
	presented, err := pres.Present(nil)
	if err != nil {
		t.Fatalf("Present(nil): %v", err)
	}
	ser, _ := presented.Serialize()
	reparsed, err := vp.ParseJOSEPresentation(ser.(string))
	if err != nil {
		t.Fatalf("re-parse after withholding: %v", err)
	}
	if err := reparsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("verify after withholding: %v", err)
	}

	// The withheld claim should not appear in the reconstructed payload.
	contents, _ := reparsed.GetContents()
	var payload map[string]interface{}
	if err := json.Unmarshal(contents, &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	toa, _ := payload["termsOfAgreement"].(map[string]interface{})
	if _, found := toa["consentedTo"]; found {
		t.Fatal("consentedTo should be withheld when presenting with no disclosures")
	}
}

// TC-C06: Structural properties cannot be made selectively disclosable.
func TestVPSDJWT_SecuredPropertiesRefused(t *testing.T) {
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const holderDID = "did:example:vp-sd-refuse"
	holderVM, _ := vmpkg.NewP256VM(holderDID, "key-1", &holderPriv.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holderDID, holderVM))

	for _, path := range []string{
		"@context",
		"type",
		"holder",
	} {
		t.Run(path, func(t *testing.T) {
			vpContents := vp.PresentationContents{
				Context: []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
				ID:      "urn:uuid:vp-sd-refuse",
				Types:   []string{"VerifiablePresentation"},
				Holder:  holderDID,
			}
			_, err := vp.NewJOSEPresentation(vpContents,
				vp.WithSDSelectivePaths([]string{path}),
				vp.WithVerificationMethodKey("key-1"),
				vp.WithResolver(resolver),
			)
			if err == nil {
				t.Fatalf("expected error for disclosable %q", path)
			}
			if !strings.Contains(err.Error(), "selective disclosure") &&
				!strings.Contains(err.Error(), "selectively disclosable") &&
				!strings.Contains(err.Error(), "selectively disclosed") &&
				!strings.Contains(err.Error(), "_sd") {
				t.Fatalf("error for %q should mention selective disclosure: %v", path, err)
			}
		})
	}
}

// TC-C06b: EnvelopedVerifiableCredential entries in the VP use the correct
// media type for both vc+jwt and vc+sd-jwt credentials.
func TestVPSDJWT_EnvelopedCredentialMediaTypes(t *testing.T) {
	token, _, _ := vpSDJWTFixture(t)

	pres, err := vp.ParseJOSEPresentation(token)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	contents, err := pres.GetContents()
	if err != nil {
		t.Fatalf("GetContents: %v", err)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(contents, &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	creds, ok := payload["verifiableCredential"].([]interface{})
	if !ok || len(creds) == 0 {
		t.Fatal("expected at least one verifiableCredential")
	}
	entry, ok := creds[0].(map[string]interface{})
	if !ok {
		t.Fatal("credential entry is not a map")
	}
	id, _ := entry["id"].(string)
	if !strings.HasPrefix(id, "data:application/vc+jwt,") {
		t.Fatalf("credential id should use vc+jwt media type, got %q", id[:min(len(id), 40)])
	}
}

// S1: A custom claim below the top level can be withheld via SD-JWT; only
// secured properties like holder are protected. A top-level one is refused
// at build (TestVPSDJWT_RootConcealmentRefusedAtBuild).
func TestVPSDJWT_CustomClaimWithheld(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:vp-sd-toplevel-issuer"
	const holderDID = "did:example:vp-sd-toplevel-holder"

	issuerVM, _ := vmpkg.NewP256VM(issuerDID, "key-1", &issuerPriv.PublicKey)
	issuerDoc := vmpkg.NewDIDDocument(issuerDID, issuerVM)
	issuerProv, _ := signer.NewP256Provider(issuerPriv)
	holderVM, _ := vmpkg.NewP256VM(holderDID, "key-1", &holderPriv.PublicKey)
	holderDoc := vmpkg.NewDIDDocument(holderDID, holderVM)
	resolver := vmpkg.NewStaticResolver(issuerDoc, holderDoc)
	holderProv, _ := signer.NewP256Provider(holderPriv)

	credContents := vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:        "urn:uuid:vp-sd-toplevel-cred",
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

	// A nested custom claim made selectively disclosable: its digest goes
	// into the _sd array of its parent object.
	vpContents := vp.PresentationContents{
		Context:               []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		ID:                    "urn:uuid:vp-sd-toplevel",
		Types:                 []string{"VerifiablePresentation"},
		Holder:                holderDID,
		VerifiableCredentials: []vc.Credential{cred},
		CustomFields: map[string]interface{}{
			"consent": map[string]interface{}{"termsOfAgreement": "I agree to the terms"},
		},
	}
	pres, err := vp.NewJOSEPresentation(vpContents,
		vp.WithSDSelectivePaths([]string{"consent.termsOfAgreement"}),
		vp.WithVerificationMethodKey("key-1"),
		vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience),
	)
	if err != nil {
		t.Fatalf("NewJOSEPresentation: %v", err)
	}
	if err := pres.AddProofByProvider(holderProv, vp.WithResolver(resolver)); err != nil {
		t.Fatalf("sign vp: %v", err)
	}
	consent := func(payload map[string]interface{}) map[string]interface{} {
		c, _ := payload["consent"].(map[string]interface{})
		return c
	}

	// Round-trip with the disclosure: claim is present.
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
		t.Fatalf("Present(all): %v", err)
	}
	ser, _ := presented.Serialize()
	token := ser.(string)

	parsed, err := vp.ParseJOSEPresentation(token)
	if err != nil {
		t.Fatalf("ParseJOSEPresentation (disclosed): %v", err)
	}
	if err := parsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("Verify (disclosed): %v", err)
	}
	contents, _ := parsed.GetContents()
	var payload map[string]interface{}
	if err := json.Unmarshal(contents, &payload); err != nil {
		t.Fatalf("contents: %v", err)
	}
	if got := consent(payload)["termsOfAgreement"]; got != "I agree to the terms" {
		t.Fatalf("consent.termsOfAgreement = %v, want 'I agree to the terms'", got)
	}

	// Round-trip without the disclosure: claim is withheld.
	withheld, err := pres.Present(nil)
	if err != nil {
		t.Fatalf("Present(nil): %v", err)
	}
	wSer, _ := withheld.Serialize()
	wParsed, err := vp.ParseJOSEPresentation(wSer.(string))
	if err != nil {
		t.Fatalf("ParseJOSEPresentation (withheld): %v", err)
	}
	if err := wParsed.Verify(vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)); err != nil {
		t.Fatalf("Verify (withheld): %v", err)
	}
	wContents, _ := wParsed.GetContents()
	var wPayload map[string]interface{}
	if err := json.Unmarshal(wContents, &wPayload); err != nil {
		t.Fatalf("contents (withheld): %v", err)
	}
	if _, found := consent(wPayload)["termsOfAgreement"]; found || consent(wPayload) == nil {
		t.Fatalf("consent = %v, want it present without termsOfAgreement when no disclosures are presented", wPayload["consent"])
	}
}

// A top-level path is refused at build: the builder writes no exp or nbf, so
// Verify would refuse the presentation once the top-level digest is
// withheld, as it does a credential.
func TestVPSDJWT_RootConcealmentRefusedAtBuild(t *testing.T) {
	const did = "did:example:vp-sd-root"
	resolver, _ := vpRulesHolder(t, did)
	for _, path := range []string{"note", "note.", ".note"} {
		_, err := vp.NewJOSEPresentation(vp.PresentationContents{
			Context:      []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			Types:        []string{"VerifiablePresentation"},
			Holder:       did,
			CustomFields: map[string]interface{}{"note": "hello"},
		}, vp.WithSDSelectivePaths([]string{path}), vp.WithVerificationMethodKey("key-1"),
			vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
		if err == nil || !strings.Contains(err.Error(), `the top-level claim "note" is concealed, and this builder writes no exp or nbf, so the presentation fails Verify`) {
			t.Errorf("path %q: err = %v, want the top-level claim refused by name", path, err)
		}
	}
	two := func(custom map[string]interface{}, paths ...string) error {
		_, err := vp.NewJOSEPresentation(vp.PresentationContents{
			Context:      []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
			Types:        []string{"VerifiablePresentation"},
			Holder:       did,
			CustomFields: custom,
		}, vp.WithSDSelectivePaths(paths), vp.WithVerificationMethodKey("key-1"),
			vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
		return err
	}
	if err := two(map[string]interface{}{"n": "a", "note": "b"}, "note", "n"); err == nil ||
		!strings.Contains(err.Error(), `the top-level claims "n", "note" are concealed,`) {
		t.Errorf("two top-level paths: err = %v, want both claims named", err)
	}
	// An empty root _sd holds no digest, which Verify does not refuse either.
	if err := two(map[string]interface{}{"_sd": []interface{}{}, "n": map[string]interface{}{"x": "a"}}, "n.x"); err != nil {
		t.Errorf("empty root _sd: err = %v, want it built", err)
	}
}

// S1b: A selective path whose first segment names a secured property must be
// refused at issuance.
func TestVPSDJWT_SecuredPropertyPathRefused(t *testing.T) {
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const holderDID = "did:example:vp-sd-secured-path"
	holderVM, _ := vmpkg.NewP256VM(holderDID, "key-1", &holderPriv.PublicKey)
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(holderDID, holderVM))

	for _, path := range []string{
		"holder",
		"nonce", // written from WithChallenge
		"aud",   // written from WithDomain
		"@context",
		"type",
	} {
		t.Run(path, func(t *testing.T) {
			vpContents := vp.PresentationContents{
				Context: []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
				ID:      "urn:uuid:vp-sd-secured-path",
				Types:   []string{"VerifiablePresentation"},
				Holder:  holderDID,
			}
			_, err := vp.NewJOSEPresentation(vpContents,
				vp.WithSDSelectivePaths([]string{path}),
				vp.WithChallenge("challenge-1"),
				vp.WithDomain("verifier.example"),
				vp.WithVerificationMethodKey("key-1"),
				vp.WithResolver(resolver),
			)
			if err == nil {
				t.Fatalf("expected error for disclosable %q", path)
			}
			if !strings.Contains(err.Error(), "selectively disclosable") &&
				!strings.Contains(err.Error(), "selective disclosure") &&
				!strings.Contains(err.Error(), "selectively disclosed") &&
				!strings.Contains(err.Error(), "_sd") {
				t.Fatalf("error for %q should mention selective disclosure: %v", path, err)
			}
		})
	}
}

// S1c: A hand-built token whose disclosure supplies "holder" must be refused
// on verify — a secured property must come from the signed payload.
func TestVPSDJWT_DisclosedSecuredPropertyRefused(t *testing.T) {
	// Build a vp+sd-jwt token by hand where "holder" comes from a disclosure
	// rather than the signed payload. The disclosure format is
	// base64url(json(["salt", "holder", "did:example:attacker"])).
	disclosure := base64.RawURLEncoding.EncodeToString(
		[]byte(`["salt123","holder","did:example:attacker"]`))

	// Compute the sha-256 digest of the disclosure for the _sd array.
	dgst := sha256.Sum256([]byte(disclosure))
	dgstB64 := base64.RawURLEncoding.EncodeToString(dgst[:])

	header := map[string]interface{}{
		"typ": "vp+sd-jwt",
		"alg": "ES256",
		"kid": "did:example:holder#key-1",
	}
	payload := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"_sd_alg":  "sha-256",
		"_sd":      []interface{}{dgstB64},
	}
	hBytes, _ := json.Marshal(header)
	pBytes, _ := json.Marshal(payload)
	token := base64.RawURLEncoding.EncodeToString(hBytes) + "." +
		base64.RawURLEncoding.EncodeToString(pBytes) + ".fake-sig~" +
		disclosure + "~"

	_, err := vp.ParseJOSEPresentation(token)
	if err == nil {
		t.Fatal("expected error: disclosure supplies a secured property (holder)")
	}
	if !strings.Contains(err.Error(), "holder") &&
		!strings.Contains(err.Error(), "selectively disclosable") &&
		!strings.Contains(err.Error(), "selective disclosure") {
		t.Fatalf("error should mention holder or selective disclosure: %v", err)
	}
}

// S1: A raw vp+sd-jwt token where _sd is nested inside "holder" (a secured
// property) must be rejected.
func TestVPSDJWT_ParserRejectsSDInsideHolder(t *testing.T) {
	header := map[string]interface{}{
		"typ": "vp+sd-jwt",
		"alg": "ES256",
		"kid": "did:example:holder#key-1",
	}
	payload := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":     []interface{}{"VerifiablePresentation"},
		"_sd_alg":  "sha-256",
		"holder": map[string]interface{}{
			"id":  "did:example:holder",
			"_sd": []interface{}{"fake-digest"},
		},
	}
	hBytes, _ := json.Marshal(header)
	pBytes, _ := json.Marshal(payload)
	token := base64.RawURLEncoding.EncodeToString(hBytes) + "." +
		base64.RawURLEncoding.EncodeToString(pBytes) + ".fake-sig~"

	_, err := vp.ParseJOSEPresentation(token)
	if err == nil {
		t.Fatal("expected error for _sd nested inside holder")
	}
	if !strings.Contains(err.Error(), "selective disclosure") {
		t.Fatalf("error should mention selective disclosure: %v", err)
	}
}

// TC-C06 (AC-C06): a vp+sd-jwt whose enveloped credential was altered after
// the issuer signed it is refused, by default and with WithVCValidation: the
// holder's own signature covers the altered bytes, so only the inner check
// catches it.
func TestVPSDJWT_TamperedInnerCredentialRefused(t *testing.T) {
	issuerPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuerDID = "did:example:vp-tamper-issuer"
	issuerVM, _ := vmpkg.NewP256VM(issuerDID, "key-1", &issuerPriv.PublicKey)
	issuerDoc := vmpkg.NewDIDDocument(issuerDID, issuerVM)
	issuerProv, _ := signer.NewP256Provider(issuerPriv)
	holderPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const holderDID = "did:example:vp-tamper-holder"
	holderVM, _ := vmpkg.NewP256VM(holderDID, "key-1", &holderPriv.PublicKey)
	resolver := vmpkg.NewStaticResolver(issuerDoc, vmpkg.NewDIDDocument(holderDID, holderVM))
	holderProv, _ := signer.NewP256Provider(holderPriv)

	cred, err := vc.NewJOSECredential(vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		Types:     []string{"VerifiableCredential"},
		Issuer:    issuerDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject:   []vc.Subject{{ID: holderDID, CustomFields: map[string]interface{}{"name": "Alice"}}},
	}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("NewJOSECredential: %v", err)
	}
	if err := cred.AddProofByProvider(issuerProv); err != nil {
		t.Fatalf("sign credential: %v", err)
	}
	signed, _ := cred.Serialize()
	parts := strings.Split(signed.(string), ".")
	var claims map[string]interface{}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	claims["credentialSubject"].(map[string]interface{})["name"] = "Mallory"
	altered, _ := json.Marshal(claims)
	parts[1] = base64.RawURLEncoding.EncodeToString(altered)
	tampered, err := vc.ParseJOSECredential(strings.Join(parts, "."))
	if err != nil {
		t.Fatalf("parse the altered credential without verifying: %v", err)
	}

	pres, err := vp.NewJOSEPresentation(vp.PresentationContents{
		Context:               []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		Types:                 []string{"VerifiablePresentation"},
		Holder:                holderDID,
		VerifiableCredentials: []vc.Credential{tampered},
		CustomFields:          map[string]interface{}{"termsOfAgreement": map[string]interface{}{"consentedTo": "policy-v2"}},
	}, vp.WithSDSelectivePaths([]string{"termsOfAgreement.consentedTo"}),
		vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatalf("NewJOSEPresentation: %v", err)
	}
	if err := pres.AddProofByProvider(holderProv, vp.WithResolver(resolver)); err != nil {
		t.Fatalf("sign presentation: %v", err)
	}
	token, _ := pres.Serialize()
	if !strings.Contains(token.(string), "~") {
		t.Fatal("the fixture is not a vp+sd-jwt")
	}

	for name, opts := range map[string][]vp.PresentationOpt{
		"default":          {vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience)},
		"WithVCValidation": {vp.WithResolver(resolver), vp.WithVCValidation(), vp.WithExpectedDomain(testVerifierAudience)},
	} {
		parsed, err := vp.ParseJOSEPresentation(token.(string))
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		if err := parsed.Verify(opts...); err == nil || !strings.Contains(err.Error(), "verify credentials") {
			t.Errorf("%s: Verify err = %v, want the enveloped credential refused", name, err)
		}
	}
}
