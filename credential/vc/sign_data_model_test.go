package vc_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
)

const (
	vcContextV1 = "https://www.w3.org/2018/credentials/v1"
	vcContextV2 = "https://www.w3.org/ns/credentials/v2"
	// The VC 1.1 context does not define the Data Integrity terms.
	dataIntegrityContext = "https://w3id.org/security/data-integrity/v2"
)

// dataModelDoc is an unsigned credential naming contexts, with members merged
// over the properties both data models require.
func dataModelDoc(t *testing.T, issuer string, contexts []string, members map[string]interface{}) []byte {
	t.Helper()
	doc := map[string]interface{}{
		"@context":          contexts,
		"id":                "urn:uuid:5f7d1a52-8b1c-4c7e-9f0a-2d7f3d1c0b11",
		"type":              []string{"VerifiableCredential"},
		"issuer":            issuer,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
	}
	for k, v := range members {
		doc[k] = v
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}

// A signed credential meets the data model its @context names: VCDM 2.0 §4.3
// wants the v2 URL first; VCDM 1.1 wants the v1 URL first (§4.1) and an
// issuanceDate that is a date-time string (§4.6).
func TestSign_HoldsTheDocumentToItsDataModel(t *testing.T) {
	did, priv, resolver := customProofDIDs(t)
	provider, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	date := map[string]interface{}{"issuanceDate": "2026-01-01T00:00:00Z"}
	v1 := []string{vcContextV1, dataIntegrityContext}

	cases := []struct {
		name     string
		contexts []string
		members  map[string]interface{}
		wantErr  string // empty: signed, and verifies
	}{
		{"VC 2.0", []string{vcContextV2}, nil, ""},
		{"VC 1.1 with issuanceDate", v1, date, ""},
		{"VC 1.1 without issuanceDate", v1, nil, "issuanceDate"},
		{"VC 1.1 with validFrom instead", v1, map[string]interface{}{"validFrom": "2026-01-01T00:00:00Z"}, "issuanceDate"},
		{"VC 1.1 with an empty issuanceDate", v1, map[string]interface{}{"issuanceDate": ""}, "issuanceDate"},
		{"VC 1.1 with a date only", v1, map[string]interface{}{"issuanceDate": "2026-01-01"}, "issuanceDate"},
		{"VC 1.1 with a number", v1, map[string]interface{}{"issuanceDate": 1767225600}, "issuanceDate"},
		{"VC 1.1 with a malformed expirationDate", v1, map[string]interface{}{
			"issuanceDate": "2026-01-01T00:00:00Z", "expirationDate": "tomorrow"}, "expirationDate"},
		{"VC 2.0 with a malformed validFrom", []string{vcContextV2}, map[string]interface{}{"validFrom": "yesterday"}, "validFrom"},
		{"VC 1.1 context not first", []string{dataIntegrityContext, vcContextV1}, date, "@context"},
		{"VC 2.0 context not first", []string{dataIntegrityContext, vcContextV2}, nil, "@context"},
	}
	for _, tc := range cases {
		raw := dataModelDoc(t, did, tc.contexts, tc.members)
		check := func(t *testing.T, err error, signed func() (vc.Credential, error)) {
			t.Helper()
			if tc.wantErr != "" {
				if !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("signed, or refused for another reason: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			cred, err := signed()
			if err != nil {
				t.Fatalf("signed credential: %v", err)
			}
			if err := cred.Verify(vc.WithResolver(resolver)); err != nil {
				t.Fatalf("verify: %v", err)
			}
		}

		t.Run(tc.name+"/AddProofByProvider", func(t *testing.T) {
			cred, err := vc.ParseJSONCredential(raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = cred.AddProofByProvider(provider, vc.WithResolver(resolver))
			check(t, err, func() (vc.Credential, error) { return cred, nil })
			if err != nil && proofOnDocument(t, cred) != nil {
				t.Fatal("refused, but a proof was attached")
			}
		})
		t.Run(tc.name+"/AddCustomProof", func(t *testing.T) {
			cred, err := vc.ParseJSONCredential(raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = cred.AddCustomProof(externalProofFor(t, cred, priv, did+"#key-1"))
			check(t, err, func() (vc.Credential, error) { return cred, nil })
			if err != nil && proofOnDocument(t, cred) != nil {
				t.Fatal("refused, but a proof was attached")
			}
		})
		t.Run(tc.name+"/ecdsa-sd-2023", func(t *testing.T) {
			cred, err := vc.ParseECDSASDCredential(raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = cred.AddProofByProvider(provider, []string{"/issuer"}, vc.WithResolver(resolver))
			// What the holder reveals is held to the data model too, so a 1.1
			// derivation reveals issuanceDate.
			reveal := []string{"/credentialSubject"}
			if _, ok := tc.members["issuanceDate"]; ok && tc.wantErr == "" {
				reveal = append(reveal, "/issuanceDate")
			}
			check(t, err, func() (vc.Credential, error) { return cred.Derive(reveal) })
		})
	}
}

// A VC 1.1 credential issued before the check, with no issuanceDate, is
// refused by Verify (VCDM 1.1 §4.6) and still verifies under
// WithLegacyDocuments.
func TestVerify_StoredCredentialWithoutIssuanceDateNeedsLegacyDocuments(t *testing.T) {
	did, priv, resolver := customProofDIDs(t)
	provider, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	// Signed below the vc package, as an earlier release signed it.
	var m jsonmap.JSONMap
	if err := json.Unmarshal(dataModelDoc(t, did, []string{vcContextV1, dataIntegrityContext}, nil), &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := m.AddECDSAProof(provider, did+"#key-1", "assertionMethod"); err != nil {
		t.Fatalf("sign: %v", err)
	}
	raw, err := m.ToJSON()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	cred, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = cred.Verify(vc.WithResolver(resolver))
	if !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), "issuanceDate") {
		t.Fatalf("verify = %v, want a refusal that names issuanceDate", err)
	}
	if err := cred.Verify(vc.WithResolver(resolver), vc.WithLegacyDocuments()); err != nil {
		t.Fatalf("verify with WithLegacyDocuments: %v", err)
	}
}

// VCDM 1.1 §4.6 has the credential state its issuanceDate. The nbf of a
// JwtProof2020 proof does not stand for it: Verify binds the body to the JWT
// only when the body shows the date nbf signs, so the SDK would attach a proof
// it then refuses.
func TestAddCustomProof_JwtProof2020DoesNotStateIssuanceDate(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	token := enc([]byte(`{"alg":"ES256K","typ":"JWT"}`)) + "." + enc([]byte(`{"nbf":1767225600}`)) + "." + enc(make([]byte, 64))
	proof := &dto.Proof{Type: "JwtProof2020", Extra: map[string]interface{}{"jwt": token}}
	attach := func(members map[string]interface{}) (*vc.JSONCredential, error) {
		cred, err := vc.ParseJSONCredential(dataModelDoc(t, "did:example:issuer", []string{vcContextV1}, members))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return cred, cred.AddCustomProof(proof)
	}
	if _, err := attach(map[string]interface{}{"issuanceDate": "2026-01-01T00:00:00Z"}); err != nil {
		t.Fatalf("with issuanceDate: %v", err)
	}
	cred, err := attach(nil)
	if !errors.Is(err, vc.ErrNonConformingDocument) || !strings.Contains(err.Error(), "issuanceDate") {
		t.Fatalf("without issuanceDate: err = %v, want ErrNonConformingDocument naming issuanceDate", err)
	}
	if proofOnDocument(t, cred) != nil {
		t.Fatal("refused, but a proof was attached")
	}
}

// On a VC 1.1 JWT, nbf MUST represent issuanceDate (VCDM 1.1 §6.3.1), and the
// builder writes nbf from ValidFrom.
func TestNewJWTCredential_VC11NeedsValidFrom(t *testing.T) {
	did, _, resolver := customProofDIDs(t)
	cases := []struct {
		name      string
		context   string
		validFrom time.Time
		wantErr   string // empty: built
	}{
		{"VC 1.1 without ValidFrom", vcContextV1, time.Time{}, "issuanceDate is missing"},
		{"VC 1.1 with ValidFrom", vcContextV1, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), ""},
		// VC-JOSE-COSE §1.1.2.1: a 2.0 credential is not carried in a vc claim.
		{"VC 2.0", vcContextV2, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), "NewJOSECredential"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := vc.NewJWTCredential(vc.CredentialContents{
				Context:   []interface{}{tc.context},
				Types:     []string{"VerifiableCredential"},
				Issuer:    did,
				ValidFrom: tc.validFrom,
				Subject:   []vc.Subject{{ID: "did:example:subject"}},
			}, vc.WithResolver(resolver))
			if tc.wantErr != "" {
				if !errors.Is(err, jose.ErrMalformed) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("built, or refused for another reason: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("build: %v", err)
			}
		})
	}
}
