package vp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// parseHolder mirrors vc.parseIssuer: both VC Data Model forms yield the id,
// anything else leaves Holder empty.
func TestParseHolder(t *testing.T) {
	tests := []struct {
		name     string
		holder   interface{}
		expected string
	}{
		{"string", "did:example:holder", "did:example:holder"},
		{"object with id", map[string]interface{}{"id": "did:example:holder", "name": "Alice"}, "did:example:holder"},
		{"object without id", map[string]interface{}{"name": "Alice"}, ""},
		{"empty string", "", ""},
		{"missing", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := PresentationData{}
			if tt.holder != nil {
				data["holder"] = tt.holder
			}
			var contents PresentationContents
			if err := parseHolder(data, &contents); err != nil {
				t.Fatalf("parseHolder: %v", err)
			}
			if contents.Holder != tt.expected {
				t.Errorf("Holder = %q, want %q", contents.Holder, tt.expected)
			}
		})
	}
}

// vpWithSignedVC returns a presentation embedding one P-256-signed credential
// that has no credentialSchema, plus a resolver for both issuer and holder.
// mutateVC lets a test tamper with the credential after signing.
func vpWithSignedVC(t *testing.T, mutateVC func(map[string]interface{})) (Presentation, *vmpkg.StaticResolver) {
	t.Helper()
	const issuer = "did:example:vcval-issuer"
	const holder = "did:example:vcval-holder"

	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	holderKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerProv, _ := signer.NewP256Provider(issuerKey)
	holderProv, _ := signer.NewP256Provider(holderKey)
	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuer, mustP256VM(t, issuer, "key-1", &issuerKey.PublicKey)),
		vmpkg.NewDIDDocument(holder, mustP256VM(t, holder, "key-1", &holderKey.PublicKey)),
	)

	cred, err := vc.ParseJSONCredential([]byte(`{
		"@context": ["https://www.w3.org/ns/credentials/v2"],
		"id": "urn:uuid:vcval-001",
		"type": ["VerifiableCredential"],
		"issuer": "` + issuer + `",
		"credentialSubject": {"id": "did:example:subject"}
	}`))
	if err != nil {
		t.Fatalf("parse vc: %v", err)
	}
	if err := cred.AddProofByProvider(issuerProv, vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign vc: %v", err)
	}
	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize vc: %v", err)
	}
	vcMap, ok := serialized.(map[string]interface{})
	if !ok {
		t.Fatalf("serialized vc is %T, want map", serialized)
	}
	if mutateVC != nil {
		mutateVC(vcMap)
	}

	vpDoc, _ := json.Marshal(map[string]interface{}{
		"@context":             []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":                 []interface{}{"VerifiablePresentation"},
		"holder":               holder,
		"verifiableCredential": []interface{}{vcMap},
	})
	pres, err := ParseJSONPresentation(vpDoc)
	if err != nil {
		t.Fatalf("parse vp: %v", err)
	}
	if err := pres.AddProofByProvider(holderProv, WithResolver(resolver)); err != nil {
		t.Fatalf("sign vp: %v", err)
	}
	return pres, resolver
}

// credentialSchema is optional in the VC Data Model, so WithVCValidation on
// its own must accept a schema-less credential with a valid proof.
func TestWithVCValidation_ProofOnlyByDefault(t *testing.T) {
	pres, resolver := vpWithSignedVC(t, nil)
	if err := pres.Verify(WithResolver(resolver), WithVCValidation()); err != nil {
		t.Fatalf("expected proof-only VC validation to pass, got: %v", err)
	}
}

// Forwarded vc options reach the embedded credential: asking for schema
// validation reinstates the credentialSchema requirement.
func TestWithVCValidation_ForwardsVCOptions(t *testing.T) {
	pres, resolver := vpWithSignedVC(t, nil)
	err := pres.Verify(WithResolver(resolver), WithVCValidation(vc.WithSchemaValidation()))
	if err == nil {
		t.Fatal("expected schema validation to reject a credential without credentialSchema")
	}
	if !strings.Contains(err.Error(), "credentialSchema is required") {
		t.Errorf("unexpected error: %v", err)
	}
}

// Dropping the schema requirement must not drop proof verification.
func TestWithVCValidation_TamperedVCRejected(t *testing.T) {
	pres, resolver := vpWithSignedVC(t, func(vcMap map[string]interface{}) {
		vcMap["credentialSubject"].(map[string]interface{})["id"] = "did:example:someone-else"
	})
	if err := pres.Verify(WithResolver(resolver), WithVCValidation()); err == nil {
		t.Fatal("expected a tampered credential to fail VC validation")
	}
}

// With WithSkipVCValidation embedded credentials are not inspected:
// only the presentation proof is checked.
func TestWithSkipVCValidation_VCsNotChecked(t *testing.T) {
	pres, resolver := vpWithSignedVC(t, func(vcMap map[string]interface{}) {
		vcMap["credentialSubject"].(map[string]interface{})["id"] = "did:example:someone-else"
	})
	if err := pres.Verify(WithResolver(resolver), WithSkipVCValidation()); err != nil {
		t.Fatalf("VC should not have been checked with WithSkipVCValidation: %v", err)
	}
}

// aud is a single string or an array of strings (RFC 7519 §4.1.3). A verifier
// that names itself with WithExpectedDomain needs an aud naming it, and an
// absent aud fails like a wrong one (DI 1.0 §4.4). A verifier that names
// nobody reads only a presentation without aud: one with aud is not meant for
// a reader that cannot identify itself (RFC 7519 §4.1.3).
func TestCheckAudience(t *testing.T) {
	const domain = "verifier.example"
	cases := []struct {
		name     string
		aud      interface{} // absentAud leaves the claim out
		expected string
		want     error // nil: accepted
	}{
		{"string match", "verifier.example", domain, nil},
		{"array contains", []interface{}{"other.example", "verifier.example"}, domain, nil},
		{"string mismatch", "other.example", domain, ErrDomainMismatch},
		{"array missing", []interface{}{"other.example"}, domain, ErrDomainMismatch},
		{"empty array", []interface{}{}, domain, ErrDomainMismatch},
		{"absent", absentAud, domain, ErrDomainMismatch},
		{"case differs", "Verifier.example", domain, ErrDomainMismatch},
		{"array non-string entries", []interface{}{1, "verifier.example"}, domain, jose.ErrMalformed},
		{"array non-string after the match", []interface{}{"verifier.example", 5}, domain, jose.ErrMalformed},
		{"wrong type", 42.0, domain, jose.ErrMalformed},
		{"object", map[string]interface{}{"aud": "verifier.example"}, domain, jose.ErrMalformed},
		{"no expected domain, aud present", "verifier.example", "", ErrAudienceUnbound},
		{"no expected domain, aud absent", absentAud, "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]interface{}{}
			if tc.aud != absentAud {
				claims["aud"] = tc.aud
			}
			err := checkAudience(claims, &presentationOptions{expectedDomain: tc.expected})
			if tc.want == nil {
				if err != nil {
					t.Fatalf("checkAudience(%v) = %v, want nil", tc.aud, err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("checkAudience(%v) = %v, want %v", tc.aud, err, tc.want)
			}
		})
	}
}

// absentAud marks a TestCheckAudience case whose claims have no aud.
var absentAud = &struct{}{}

// S3: CustomFields must reject reserved VCDM 2.0 keys.
func TestValidateCustomFields_RejectsReserved(t *testing.T) {
	for _, key := range []string{
		"@context", "type", "id", "holder",
		"validFrom", "validUntil", "verifiableCredential", "proof",
	} {
		t.Run(key, func(t *testing.T) {
			err := validateCustomFields(map[string]interface{}{key: "anything"})
			if err == nil {
				t.Fatalf("expected error for reserved key %q", key)
			}
			if !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "reserved") {
				t.Fatalf("error should mention %q and reserved: %v", key, err)
			}
		})
	}
}

// A key that differs from a reserved one only by case is refused too:
// encoding/json reads "Holder" into a holder field, so a consumer would take
// the custom value for the holder.
func TestValidateCustomFields_RejectsCaseVariantsOfReserved(t *testing.T) {
	for _, key := range []string{"Holder", "TYPE", "Id", "VerifiableCredential", "@Context", "validuntil"} {
		t.Run(key, func(t *testing.T) {
			if err := validateCustomFields(map[string]interface{}{key: "anything"}); err == nil {
				t.Fatalf("accepted CustomFields key %q", key)
			}
		})
	}
}

// S3: CustomFields with non-reserved keys must be accepted.
func TestValidateCustomFields_AcceptsCustom(t *testing.T) {
	err := validateCustomFields(map[string]interface{}{
		"termsOfAgreement": "value",
		"customClaim":      42,
	})
	if err != nil {
		t.Fatalf("expected no error for custom keys: %v", err)
	}
}

// S3: serializePresentationContents propagates the reserved-key error.
func TestSerializePresentationContents_RejectsReservedCustomFields(t *testing.T) {
	vpc := &PresentationContents{
		Context:      []interface{}{"https://www.w3.org/ns/credentials/v2"},
		Types:        []string{"VerifiablePresentation"},
		Holder:       "did:example:holder",
		CustomFields: map[string]interface{}{"holder": "did:example:attacker"},
	}
	_, err := serializePresentationContents(vpc, carryByValue)
	if err == nil {
		t.Fatal("expected error for reserved CustomFields key 'holder'")
	}
	if !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("error should mention reserved: %v", err)
	}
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

// An oversized proof set is refused before the embedded credentials are
// verified: the tampered credential is not reached.
func TestWithMaxProofs_RefusedBeforeVCValidation(t *testing.T) {
	pres, resolver := vpWithSignedVC(t, func(vcMap map[string]interface{}) {
		vcMap["credentialSubject"].(map[string]interface{})["id"] = "did:example:someone-else"
	})
	jp := pres.(*JSONPresentation)
	jp.presentationData["proof"] = []interface{}{jp.presentationData["proof"], jp.presentationData["proof"]}

	err := pres.Verify(WithResolver(resolver), WithVCValidation(), WithMaxProofs(1))
	if !errors.Is(err, jsonmap.ErrTooManyProofs) {
		t.Fatalf("err = %v, want ErrTooManyProofs", err)
	}
}

// A challenge mismatch names the nonce the presentation carries, also when it
// is not a string, so the caller sees what was received.
func TestCheckChallenge_NamesTheNonceReceived(t *testing.T) {
	opts := &presentationOptions{expectedChallenge: "n-1"}
	for _, c := range []struct {
		claims map[string]interface{}
		want   string
	}{
		{map[string]interface{}{"nonce": "n-2"}, `nonce "n-2"`},
		{map[string]interface{}{"nonce": 5.0}, `nonce 5`},
		{map[string]interface{}{"nonce": nil}, `nonce null`},
		{map[string]interface{}{"nonce": map[string]interface{}{"n": "1"}}, `nonce {"n":"1"}`},
		{map[string]interface{}{}, `nonce ""`},
	} {
		err := checkChallenge(c.claims, opts)
		if !errors.Is(err, ErrChallengeMismatch) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: err = %v, want ErrChallengeMismatch naming %s", c.claims, err, c.want)
		}
	}
}
