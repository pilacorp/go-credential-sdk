package vp_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/vp"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// TC-B05: a VP with an empty verifiableCredential array must pass with
// WithVCValidation. The old code rejected with "credential input is nil".
func TestEmptyVP_WithVCValidation(t *testing.T) {
	const did = "did:example:empty-vp"
	resolver, prov := joseVPFixture(t, did)

	contents := joseVPContents(did)
	// Explicitly no credentials.
	contents.VerifiableCredentials = nil

	p, err := vp.NewJOSEPresentation(contents,
		vp.WithVerificationMethodKey("key-1"),
		vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience),
	)
	if err != nil {
		t.Fatalf("NewJOSEPresentation: %v", err)
	}
	if err := p.AddProofByProvider(prov, vp.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}

	serialized, err := p.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	token := serialized.(string)

	_, err = vp.ParsePresentation([]byte(token),
		vp.WithVCValidation(),
		vp.WithVerifyProof(),
		vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience),
	)
	if err != nil {
		t.Fatalf("ParsePresentation(empty VP + WithVCValidation) = %v, want nil", err)
	}
}

// TC-B06: a VP with no verifiableCredential key at all must also pass.
func TestEmptyVP_NoVerifiableCredentialKey(t *testing.T) {
	const did = "did:example:empty-vp2"
	resolver, prov := joseVPFixture(t, did)
	kid := did + "#key-1"

	// Build a VP payload by hand with no verifiableCredential field.
	payload := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":     []interface{}{"VerifiablePresentation"},
		"holder":   did,
		"aud":      testVerifierAudience,
	}
	token := signJOSEVP(t, prov, kid, payload)

	_, err := vp.ParsePresentation([]byte(token),
		vp.WithVCValidation(),
		vp.WithVerifyProof(),
		vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience),
	)
	if err != nil {
		t.Fatalf("ParsePresentation(no VC key + WithVCValidation) = %v, want nil", err)
	}
}

// TC-B07: a VP with verifiableCredential present as an empty array must be
// rejected. VCDM 2.0 §4.13: "The value MUST be one or more verifiable
// credential … objects." — present-and-empty violates the lower bound.
func TestEmptyVP_EmptyArrayRejected(t *testing.T) {
	const did = "did:example:empty-array-vp"
	resolver, prov := joseVPFixture(t, did)
	kid := did + "#key-1"

	// Build a VP payload by hand with an explicit empty array.
	payload := map[string]interface{}{
		"@context":             []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":                 []interface{}{"VerifiablePresentation"},
		"holder":               did,
		"aud":                  testVerifierAudience,
		"verifiableCredential": []interface{}{},
	}
	token := signJOSEVP(t, prov, kid, payload)

	_, err := vp.ParsePresentation([]byte(token),
		vp.WithVCValidation(),
		vp.WithVerifyProof(),
		vp.WithResolver(resolver), vp.WithExpectedDomain(testVerifierAudience),
	)
	if err == nil {
		t.Fatal("ParsePresentation(empty array VC) should error")
	}
	if !strings.Contains(err.Error(), "empty") {
		t.Fatalf("unexpected error: %v (want message about empty verifiableCredential)", err)
	}
}

// VCDM 2.0 §4.13: a present verifiableCredential holds one or more
// credentials. An empty array is refused when the presentation is parsed, on
// every route, whatever options are passed.
func TestEmptyVP_EmptyArrayRejectedAtParse(t *testing.T) {
	const did = "did:example:empty-array-vp"
	_, prov := joseVPFixture(t, did)
	for value, goValue := range map[string]interface{}{"[]": []interface{}{}, "null": nil} {
		payload := map[string]interface{}{
			"@context":             []interface{}{"https://www.w3.org/ns/credentials/v2"},
			"type":                 []interface{}{"VerifiablePresentation"},
			"holder":               did,
			"verifiableCredential": goValue,
		}
		jsonLD := []byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiablePresentation"],"holder":"` + did + `","verifiableCredential":` + value + `}`)
		for name, raw := range map[string][]byte{
			"JSON-LD": jsonLD,
			"vp+jwt":  []byte(signJOSEVP(t, prov, did+"#key-1", payload)),
			"VC 1.1 JWT": []byte(base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." +
				base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"`+did+`","vp":{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiablePresentation"],"verifiableCredential":`+value+`}}`)) +
				".c2ln"),
		} {
			if _, err := vp.ParsePresentation(raw); !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), "null or empty") {
				t.Errorf("%s, verifiableCredential %s: err = %v, want it refused", name, value, err)
			}
		}
	}
}
