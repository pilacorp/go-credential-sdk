package vc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"net/http"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	credentialstatus "github.com/pilacorp/go-credential-sdk/credential/common/credential-status"
	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/sdjwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

func TestParseCredential(t *testing.T) {
	fixedTime, _ := time.Parse(time.RFC3339, "2025-08-05T10:00:00Z")
	validJSON := []byte(`{
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "id": "urn:uuid:1234",
        "type": ["VerifiableCredential"],
        "issuer": "did:example:issuer",
        "validFrom": "2025-08-05T10:00:00Z",
        "credentialSubject": {"id": "did:example:subject1", "name": "John Doe"},
        "credentialSchema": {"id": "https://example.org/schema/1", "type": "JsonSchemaValidator2019"},
        "credentialStatus": {"id": "https://example.org/status/1", "type": "StatusList2021Entry"},
        "proof": {"type": "Ed25519Signature2020", "created": "2025-08-05T10:00:00Z", "proofValue": "signature"}
    }`)
	validJWTtoken := "eyJhbGciOiJFUzI1NksiLCJraWQiOiJkaWQ6bmRhOnRlc3RuZXQ6MHg4YjNiMWRlZThlMDBjYjk1ZjhiMmExZDFhOWE3Y2I4ZmU3ZDQ5MGNlI2tleS0xIiwidHlwIjoiSldUIn0.eyJ2YyI6eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiLCJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvZXhhbXBsZXMvdjIiXSwiY3JlZGVudGlhbFNjaGVtYSI6eyJpZCI6Imh0dHBzOi8vZXhhbXBsZS5vcmcvc2NoZW1hcy9lZHVjYXRpb25hbC1jcmVkZW50aWFsLmpzb24iLCJ0eXBlIjoiSnNvblNjaGVtYSJ9LCJjcmVkZW50aWFsU3RhdHVzIjp7ImlkIjoiaHR0cHM6Ly9leGFtcGxlLm9yZy9jcmVkZW50aWFscy9zdGF0dXMvMTIzIiwic3RhdHVzTGlzdEluZGV4IjoiMTIzIiwic3RhdHVzUHVycG9zZSI6InJldm9jYXRpb24iLCJ0eXBlIjoiQml0c3RyaW5nU3RhdHVzTGlzdEVudHJ5In0sImNyZWRlbnRpYWxTdWJqZWN0Ijp7ImRlZ3JlZSI6IkJhY2hlbG9yIG9mIFNjaWVuY2UiLCJncmFkdWF0aW9uWWVhciI6MjAyMywiaWQiOiJkaWQ6a2V5OnoyZG16RDgxY2dQeDhWa2k3SmJ1dU1tRllyV1BnWW95dHlrVVozZXlxaHQxajlLYnNFWXZkcmp4TWpRNHRwbmplOUJEQlR6dU5EUDNrbm42cUxaRXJ6ZDRiSjVnbzJDQ2hvUGpkNUdBSDN6cEZKUDVmdXdTazY2VTVQcTZFaEY0bktuSHpEbnpuRVA4Zlg5OW5aR2d3YkFoMW83R2oxWDUyVGRoZjdVNEtUazY2eHNBNXIiLCJuYW1lIjoiSm9obiBEb2UiLCJ1bml2ZXJzaXR5IjoiVGVzdCBVbml2ZXJzaXR5In0sImlkIjoidXJuOnV1aWQ6c2lnbmF0dXJlLXRlc3QtY3JlZGVudGlhbC0xMjM0NTY3OCIsImlzc3VlciI6ImRpZDpuZGE6dGVzdG5ldDoweDhiM2IxZGVlOGUwMGNiOTVmOGIyYTFkMWE5YTdjYjhmZTdkNDkwY2UiLCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIiwiRWR1Y2F0aW9uYWxDcmVkZW50aWFsIl0sInZhbGlkRnJvbSI6IjIwMjQtMDEtMDFUMDA6MDA6MDBaIiwidmFsaWRVbnRpbCI6IjIwMjUtMDEtMDFUMDA6MDA6MDBaIn19.aDZAa9pMUFaK5F0LE1S9B-ZL1814OwFaQNKvNr5G-HQTPLPNkIFB0ii9fTeDFMQXUiuEf09oBa7s0k0IHdrP0w"

	tests := []struct {
		name        string
		inputJSON   []byte
		opts        []CredentialOpt
		expected    CredentialData
		expectError bool
		errorMsg    string
	}{
		{
			name:      "Valid credential JSON",
			inputJSON: validJSON,
			opts:      []CredentialOpt{},
			expected: CredentialData{
				"@context":          []interface{}{"https://www.w3.org/2018/credentials/v1"},
				"id":                "urn:uuid:1234",
				"type":              []interface{}{"VerifiableCredential"},
				"issuer":            "did:example:issuer",
				"validFrom":         fixedTime.Format(time.RFC3339),
				"credentialSubject": map[string]interface{}{"id": "did:example:subject1", "name": "John Doe"},
				"credentialSchema":  map[string]interface{}{"id": "https://example.org/schema/1", "type": "JsonSchemaValidator2019"},
				"credentialStatus":  map[string]interface{}{"id": "https://example.org/status/1", "type": "StatusList2021Entry"},
				"proof":             map[string]interface{}{"type": "Ed25519Signature2020", "created": fixedTime.Format(time.RFC3339), "proofValue": "signature"},
			},
			expectError: false,
		},
		{
			name:        "Empty JSON",
			inputJSON:   []byte{},
			opts:        []CredentialOpt{},
			expectError: true,
			errorMsg:    "JSON string is empty",
		},
		{
			name:        "Invalid JSON",
			inputJSON:   []byte(`{invalid}`),
			opts:        []CredentialOpt{},
			expectError: true,
			errorMsg:    "failed to parse credential",
		},
		{
			name:        "Valid Educational Credential",
			inputJSON:   []byte(validJWTtoken),
			opts:        []CredentialOpt{},
			expectError: false,
			expected:    buildExpectedEducationalCredential(),
		},
		{
			// buildDummySDJWT glues a made-up disclosure onto a plain VC 1.1
			// JWT. The VC 1.1 path no longer carries selective disclosure
			// (#100), so the combined form is refused outright, before any
			// disclosure is looked at.
			name:        "A JWT with a fabricated disclosure glued on",
			inputJSON:   []byte(buildDummySDJWT(validJWTtoken)),
			opts:        []CredentialOpt{},
			expectError: true,
			errorMsg:    ErrSDJWTRequiresJOSE.Error(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ParseCredential(tt.inputJSON, tt.opts...)

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
				return
			}

			require.NoError(t, err)
			// Check the credential type and access the appropriate field
			if _, ok := result.(*JSONCredential); ok {
				embeddedCred := result.(*JSONCredential)
				assert.Equal(t, tt.expected, CredentialData(embeddedCred.credentialData), "Credential mismatch")
			} else if _, ok := result.(*JWTCredential); ok {
				jwtCred := result.(*JWTCredential)
				payloadData, err := jwtCred.GetContents()
				if err != nil {
					t.Fatalf("GetContents failed: %v", err)
				}
				var payloadMap map[string]interface{}
				err = json.Unmarshal(payloadData, &payloadMap)
				if err != nil {
					t.Fatalf("Failed to unmarshal payload: %v", err)
				}
				assert.Equal(t, tt.expected, CredentialData(payloadMap), "Credential mismatch")
			}
		})
	}
}

// buildDummySDJWT wraps a plain JWT into an SD-JWT by appending a
// syntactically valid disclosure that does not affect the payload.
// buildDummySDJWT returns a plain JWT with one fabricated disclosure appended —
// an SD-JWT costume over a token that never had any selectively disclosed field.
func buildDummySDJWT(jwtStr string) string {
	// Simple disclosure array [salt, name, value]
	arr := []interface{}{"salt", "x", "y"}
	b, _ := json.Marshal(arr)
	D := base64.RawURLEncoding.EncodeToString(b)

	sd := jwtStr + "~" + D + "~"

	if !sdjwt.IsSDJWT(sd) {
		// In case of unexpected format change, we still return the original JWT.
		return jwtStr
	}

	return sd
}

func buildExpectedEducationalCredential() CredentialData {
	return CredentialData{
		"@context": []interface{}{
			"https://www.w3.org/ns/credentials/v2",
			"https://www.w3.org/ns/credentials/examples/v2",
		},
		"id":         "urn:uuid:signature-test-credential-12345678",
		"type":       []interface{}{"VerifiableCredential", "EducationalCredential"},
		"issuer":     "did:nda:testnet:0x8b3b1dee8e00cb95f8b2a1d1a9a7cb8fe7d490ce",
		"validFrom":  "2024-01-01T00:00:00Z",
		"validUntil": "2025-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{
			"degree":         "Bachelor of Science",
			"graduationYear": float64(2023),
			"id":             "did:key:z2dmzD81cgPx8Vki7JbuuMmFYrWPgYoytykUZ3eyqht1j9KbsEYvdrjxMjQ4tpnje9BDBTzuNDP3knn6qLZErzd4bJ5go2CChoPjd5GAH3zpFJP5fuwSk66U5Pq6EhF4nKnHzDnznEP8fX99nZGgwbAh1o7Gj1X52Tdhf7U4KTk66xsA5r",
			"name":           "John Doe",
			"university":     "Test University",
		},
		"credentialSchema": map[string]interface{}{
			"id":   "https://example.org/schemas/educational-credential.json",
			"type": "JsonSchema",
		},
		"credentialStatus": map[string]interface{}{
			"id":              "https://example.org/credentials/status/123",
			"statusListIndex": "123",
			"statusPurpose":   "revocation",
			"type":            "BitstringStatusListEntry",
		},
	}
}

func TestCreateCredentialWithContents(t *testing.T) {
	tests := []struct {
		name        string
		input       CredentialContents
		expected    CredentialData
		expectError bool
		errorMsg    string
	}{
		{
			name: "Valid JSON contents",
			input: CredentialContents{
				Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
				ID:      "urn:uuid:1234",
				Issuer:  "did:example:issuer",
				Types:   []string{"VerifiableCredential"},
				Subject: []Subject{{ID: "did:example:subject"}},
			},
			expected: CredentialData{
				"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
				"id":                "urn:uuid:1234",
				"issuer":            "did:example:issuer",
				"type":              "VerifiableCredential",
				"credentialSubject": CredentialData{"id": "did:example:subject"},
			},
			expectError: false,
		},
		{
			name:        "Empty contents",
			input:       CredentialContents{},
			expectError: true,
			errorMsg:    "credential contents must have at least one of: context, ID, or issuer",
		},
		{
			name: "Missing type",
			input: CredentialContents{
				Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
				Issuer:  "did:example:issuer",
				Subject: []Subject{{ID: "did:example:subject"}},
			},
			expectError: true,
			errorMsg:    "credential is missing type",
		},
		{
			name: "Missing credentialSubject",
			input: CredentialContents{
				Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
				Issuer:  "did:example:issuer",
				Types:   []string{"VerifiableCredential"},
			},
			expectError: true,
			errorMsg:    "credential is missing credentialSubject",
		},
		{
			// The builder writes no issuanceDate, which VC 1.1 requires.
			name: "VC 1.1 context",
			input: CredentialContents{
				Context:   []interface{}{"https://www.w3.org/2018/credentials/v1"},
				Issuer:    "did:example:issuer",
				Types:     []string{"VerifiableCredential"},
				ValidFrom: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
				Subject:   []Subject{{ID: "did:example:subject"}},
			},
			expectError: true,
			errorMsg:    "credential must name \"https://www.w3.org/ns/credentials/v2\" first in @context",
		},
		{
			name: "VC 2.0 context not first",
			input: CredentialContents{
				Context: []interface{}{"https://www.w3.org/ns/credentials/examples/v2", "https://www.w3.org/ns/credentials/v2"},
				Issuer:  "did:example:issuer",
				Types:   []string{"VerifiableCredential"},
				Subject: []Subject{{ID: "did:example:subject"}},
			},
			expectError: true,
			errorMsg:    "credential must name \"https://www.w3.org/ns/credentials/v2\" first in @context",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := NewJSONCredential(tt.input)

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
				assert.Nil(t, result, "Result should be nil when error is expected")
				_, err = NewECDSASDCredential(tt.input)
				assert.ErrorContains(t, err, tt.errorMsg)
				return
			}

			require.NoError(t, err)
			assert.NotNil(t, result, "Result should not be nil when no error is expected")

			// result is already a *JSONCredential (typed constructor).
			assert.Equal(t, tt.expected, CredentialData(result.credentialData), "JSON Credential mismatch")
		})
	}
}

func TestParseContext(t *testing.T) {
	tests := []struct {
		name        string
		credential  CredentialData
		expected    []interface{}
		expectError bool
		errorMsg    string
	}{
		{
			name:       "Valid context",
			credential: CredentialData{"@context": []interface{}{"https://www.w3.org/2018/credentials/v1", map[string]interface{}{"custom": "context"}}},
			expected:   []interface{}{"https://www.w3.org/2018/credentials/v1", map[string]interface{}{"custom": "context"}},
		},
		{
			name:        "Invalid context type",
			credential:  CredentialData{"@context": []interface{}{1}},
			expectError: true,
			errorMsg:    "unsupported context type: int",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var contents CredentialContents
			err := parseContext(CredentialData(tt.credential), &contents)

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.expected, contents.Context)
		})
	}
}

func TestParseID(t *testing.T) {
	credential := CredentialData{"id": "urn:uuid:1234"}
	var contents CredentialContents
	err := parseID(credential, &contents)
	require.NoError(t, err)
	assert.Equal(t, "urn:uuid:1234", contents.ID)
}

func TestParseTypes(t *testing.T) {
	tests := []struct {
		name        string
		credential  CredentialData
		expected    []string
		expectError bool
		errorMsg    string
	}{
		{
			name:       "Single type",
			credential: CredentialData{"type": "VerifiableCredential"},
			expected:   []string{"VerifiableCredential"},
		},
		{
			name:       "Multiple types",
			credential: CredentialData{"type": []interface{}{"VerifiableCredential", "CustomCredential"}},
			expected:   []string{"VerifiableCredential", "CustomCredential"},
		},
		{
			name:        "Invalid type",
			credential:  CredentialData{"type": 123},
			expectError: true,
			errorMsg:    "unsupported type field: int",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var contents CredentialContents
			err := parseTypes(tt.credential, &contents)

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.expected, contents.Types)
		})
	}
}

func TestParseIssuer(t *testing.T) {
	tests := []struct {
		name     string
		issuer   interface{}
		expected string
	}{
		{"string", "did:example:issuer", "did:example:issuer"},
		{"object with id", map[string]interface{}{"id": "did:example:issuer", "name": "Example"}, "did:example:issuer"},
		{"object without id", map[string]interface{}{"name": "Example"}, ""},
		{"empty string", "", ""},
		{"missing", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			credential := CredentialData{}
			if tt.issuer != nil {
				credential["issuer"] = tt.issuer
			}
			var contents CredentialContents
			err := parseIssuer(credential, &contents)
			require.NoError(t, err)
			assert.Equal(t, tt.expected, contents.Issuer)
		})
	}
}

func TestParseDates(t *testing.T) {
	fixedTime, _ := time.Parse(time.RFC3339, "2025-08-05T10:00:00Z")
	credential := CredentialData{
		"validFrom":  fixedTime.Format(time.RFC3339),
		"validUntil": fixedTime.Add(24 * time.Hour).Format(time.RFC3339),
	}

	var contents CredentialContents
	err := parseDates(credential, &contents)
	require.NoError(t, err)
	assert.Equal(t, fixedTime, contents.ValidFrom)
	assert.Equal(t, fixedTime.Add(24*time.Hour), contents.ValidUntil)
}

func TestCheckExpiration_ValidWindow(t *testing.T) {
	now := time.Now()
	credential := CredentialData{
		"validFrom":  now.Add(-1 * time.Hour).Format(time.RFC3339),
		"validUntil": now.Add(1 * time.Hour).Format(time.RFC3339),
	}

	err := checkExpiration(credential, 0)
	require.NoError(t, err)
}

func TestCheckExpiration_NotValidYet(t *testing.T) {
	now := time.Now()
	credential := CredentialData{
		"validFrom": now.Add(1 * time.Hour).Format(time.RFC3339),
	}

	err := checkExpiration(credential, 0)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "credential is not valid yet")
}

func TestCheckExpiration_Expired(t *testing.T) {
	now := time.Now()
	credential := CredentialData{
		"validUntil": now.Add(-1 * time.Hour).Format(time.RFC3339),
	}

	err := checkExpiration(credential, 0)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "credential is expired")
}

func TestCheckExpiration_V1ExpirationDatePassed(t *testing.T) {
	credential := CredentialData{
		"issuanceDate":   time.Now().Add(-2 * time.Hour).Format(time.RFC3339),
		"expirationDate": time.Now().Add(-1 * time.Hour).Format(time.RFC3339),
	}

	require.ErrorContains(t, checkExpiration(credential, 0), "credential is expired")
}

func TestCheckExpiration_V1IssuanceDateAhead(t *testing.T) {
	credential := CredentialData{
		"issuanceDate": time.Now().Add(1 * time.Hour).Format(time.RFC3339),
	}

	require.ErrorContains(t, checkExpiration(credential, 0), "credential is not valid yet")
}

// VCDM 1.1 dates are XML Schema dateTime values: the time zone may be left
// out (read as UTC) and T24:00:00 is the end of the day.
func TestCheckExpiration_V1DatesInXMLSchemaForms(t *testing.T) {
	credential := CredentialData{
		"issuanceDate":   "2020-01-01T00:00:00",
		"expirationDate": "2999-12-31T24:00:00Z",
	}

	require.NoError(t, checkExpiration(credential, 0))
}

func TestParseSubject(t *testing.T) {
	tests := []struct {
		name        string
		credential  CredentialData
		expected    []Subject
		expectError bool
		errorMsg    string
	}{
		{
			name:       "Single subject",
			credential: CredentialData{"credentialSubject": map[string]interface{}{"id": "did:example:subject1", "name": "John Doe"}},
			expected:   []Subject{{ID: "did:example:subject1", CustomFields: map[string]interface{}{"name": "John Doe"}}},
		},
		{
			name:       "Multiple subjects",
			credential: CredentialData{"credentialSubject": []interface{}{map[string]interface{}{"id": "did:example:subject1"}, map[string]interface{}{"id": "did:example:subject2"}}},
			expected:   []Subject{{ID: "did:example:subject1", CustomFields: map[string]interface{}{}}, {ID: "did:example:subject2", CustomFields: map[string]interface{}{}}},
		},
		{
			name:        "Invalid subject format",
			credential:  CredentialData{"credentialSubject": 123},
			expectError: true,
			errorMsg:    "unsupported subject format: int",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var contents CredentialContents
			err := parseSubject(tt.credential, &contents)

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tt.errorMsg)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.expected, contents.Subject)
		})
	}
}

func TestParseSchema(t *testing.T) {
	credential := CredentialData{
		"credentialSchema": map[string]interface{}{"id": "https://example.org/schema/1", "type": "JsonSchemaValidator2019"},
	}

	var contents CredentialContents
	err := parseSchema(credential, &contents)
	require.NoError(t, err)
	assert.Equal(t, []Schema{{ID: "https://example.org/schema/1", Type: "JsonSchemaValidator2019"}}, contents.Schemas)
}

func TestParseStatus(t *testing.T) {
	credential := CredentialData{
		"credentialStatus": map[string]interface{}{"id": "https://example.org/status/1", "type": "StatusList2021Entry"},
	}

	var contents CredentialContents
	err := parseStatus(credential, &contents)
	require.NoError(t, err)
	assert.Equal(t, []Status{{ID: "https://example.org/status/1", Type: "StatusList2021Entry"}}, contents.CredentialStatus)
}

func TestParseProofs(t *testing.T) {
	fixedTime, _ := time.Parse(time.RFC3339, "2025-08-05T10:00:00Z")
	credential := CredentialData{
		"proof": map[string]interface{}{"type": "Ed25519Signature2020", "created": fixedTime.Format(time.RFC3339)},
	}

	var contents CredentialContents
	err := parseProofs(credential, &contents)
	require.NoError(t, err)
	// Note: parseProofs now returns nil since CredentialContents doesn't have Proofs field
	// The test just verifies no error occurs
}

func TestSubjectFromJSON(t *testing.T) {
	input := CredentialData{"id": "did:example:subject1", "name": "John Doe"}
	expected := Subject{ID: "did:example:subject1", CustomFields: map[string]interface{}{"name": "John Doe"}}

	result, err := SubjectFromJSON(input)
	require.NoError(t, err)
	assert.Equal(t, expected, result)
}

func TestParseStatusEntry(t *testing.T) {
	input := map[string]interface{}{
		"id":                   "https://example.org/status/1",
		"type":                 "StatusList2021Entry",
		"statusPurpose":        "revocation",
		"statusListIndex":      "123",
		"statusListCredential": "https://example.org/credential/1",
	}
	expected := Status{
		ID:                   "https://example.org/status/1",
		Type:                 "StatusList2021Entry",
		StatusPurpose:        "revocation",
		StatusListIndex:      "123",
		StatusListCredential: "https://example.org/credential/1",
	}

	result, err := parseStatusEntry(input)
	require.NoError(t, err)
	assert.Equal(t, expected, result)
}

func TestParseSchemaID(t *testing.T) {
	input := map[string]interface{}{"id": "https://example.org/schema/1", "type": "JsonSchemaValidator2019"}
	expected := Schema{ID: "https://example.org/schema/1", Type: "JsonSchemaValidator2019"}

	result, err := parseSchemaID(input)
	require.NoError(t, err)
	assert.Equal(t, expected, result)
}

func TestParseStringField(t *testing.T) {
	input := CredentialData{"id": "did:example:subject1"}
	result, err := parseStringField(input, "id")
	require.NoError(t, err)
	assert.Equal(t, "did:example:subject1", result)

	_, err = parseStringField(CredentialData{"id": 123}, "id")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "field \"id\" must be a string")
}

func TestCheckRevocation_RevokedJSONCredential(t *testing.T) {
	// auth-dev.pila.vn resolves to a private address; bypass SSRF for this test.
	credentialstatus.SetDefaultHTTPClient(&http.Client{Timeout: 10 * time.Second})
	t.Cleanup(func() { credentialstatus.SetDefaultHTTPClient(nil) })

	credentialJSON := []byte(`{
	  "id": "did:nda:testnet:95c00e62-76ff-46a1-b2bc-f1d3b80d0aa9",
	  "type": "VerifiableCredential",
	  "proof": {
	    "type": "DataIntegrityProof",
	    "created": "2025-12-03T14:31:25Z",
	    "proofValue": "e693cea7102b8edee4ccc12a48682fe2836a28c52cc6936600ec39e962cec89b729ccf98d96c2124ee23cee9cdacaef0c31565a98a09b3a5087bb0c7cdf1df48",
	    "cryptosuite": "ecdsa-rdfc-2019",
	    "proofPurpose": "assertionMethod",
	    "verificationMethod": "did:nda:testnet:0x222137fb0099115bd0b0446c4d66c81ccf41e0bb#key-1"
	  },
	  "issuer": "did:nda:testnet:0x222137fb0099115bd0b0446c4d66c81ccf41e0bb",
	  "@context": [
	    "https://www.w3.org/ns/credentials/v2",
	    "https://www.w3.org/ns/credentials/examples/v2"
	  ],
	  "validFrom": "2025-08-29T09:01:51Z",
	  "validUntil": "2026-08-29T09:01:51Z",
	  "credentialSchema": {
	    "id": "https://auth-dev.pila.vn/api/v1/schemas/71a14ce1-c8fa-4df4-960b-e18bb6282cee",
	    "type": "JsonSchema"
	  },
	  "credentialStatus": {
	    "id": "did:nda:testnet:0x222137fb0099115bd0b0446c4d66c81ccf41e0bb/credentials/status/0#18",
	    "type": "BitstringStatusListEntry",
	    "statusPurpose": "revocation",
	    "statusListIndex": "18",
	    "statusListCredential": "https://auth-dev.pila.vn/api/v1/issuers/did:nda:testnet:0x222137fb0099115bd0b0446c4d66c81ccf41e0bb/credentials/status/0"
	  },
	  "credentialSubject": {
	    "id": "did:nda:testnet:0x222137fb0099115bd0b0446c4d66c81ccf41e0bb",
	    "age": 10,
	    "name": "Test Create",
	    "salary": 50000,
	    "department": "Engineering"
	  }
	}`)

	_, err := ParseCredential(credentialJSON, WithCheckRevocation(), WithLegacyStatusList(), WithVerifyProof(), WithBaseURL("https://auth-dev.pila.vn/api/v1/did"))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "credential status is set for purpose")
}

func TestCheckRevocation_NotRevokedJSONCredential(t *testing.T) {
	credentialJSON := []byte(`{
	  "id": "did:nda:testnet:593c544e-6df8-4bfa-bc61-c45b53b07b03",
	  "type": "VerifiableCredential",
	  "issuer": "did:pila:testnet:0xedf82c5366eeffcbef566b2edffab102d140f212",
	  "@context": [
	    "https://www.w3.org/ns/credentials/v2",
	    "https://www.w3.org/ns/credentials/examples/v2"
	  ],
	  "validFrom": "2025-09-25T07:57:04Z",
	  "validUntil": "2026-09-25T07:57:04Z",
	  "credentialSchema": {
	    "id": "https://auth-dev.pila.vn/api/v1/schemas/63a39bc9-b52b-42cb-be7e-28c096d93174",
	    "type": "JsonSchema"
	  },
	  "credentialStatus": {
	    "id": "did:pila:testnet:0xedf82c5366eeffcbef566b2edffab102d140f212/credentials/status/260#790",
	    "type": "BitstringStatusListEntry",
	    "statusPurpose": "revocation",
	    "statusListIndex": "790",
	    "statusListCredential": "https://auth-dev.pila.vn/api/v1/issuers/did:pila:testnet:0xedf82c5366eeffcbef566b2edffab102d140f212/credentials/status/260"
	  },
	  "credentialSubject": {
	    "id": "did:pila:testnet:0xedf82c5366eeffcbef566b2edffab102d140f212",
	    "age": 10,
	    "name": "Test Create JSON",
	    "salary": 50000,
	    "department": "Engineering"
	  }
	}`)

	// This unsigned credential cannot have its proof verified, so
	// WithCheckRevocation requires WithVerifyProof and the guard
	// fires before any outbound request.
	_, err := ParseCredential(credentialJSON, WithCheckRevocation(), WithBaseURL("https://auth-dev.pila.vn/api/v1/did"))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "WithCheckRevocation requires WithVerifyProof")
}

func TestCheckRevocation_EmptyStatusJSONCredential(t *testing.T) {
	credentialJSON := []byte(`{
	  "id": "did:nda:testnet:593c544e-6df8-4bfa-bc61-c45b53b07b03",
	  "type": "VerifiableCredential",
	  "issuer": "did:pila:testnet:0xedf82c5366eeffcbef566b2edffab102d140f212",
	  "@context": [
	    "https://www.w3.org/ns/credentials/v2",
	    "https://www.w3.org/ns/credentials/examples/v2"
	  ],
	  "validFrom": "2025-09-25T07:57:04Z",
	  "validUntil": "2026-09-25T07:57:04Z",
	  "credentialSchema": {
	    "id": "https://auth-dev.pila.vn/api/v1/schemas/63a39bc9-b52b-42cb-be7e-28c096d93174",
	    "type": "JsonSchema"
	  },
	  "credentialStatus": {},
	  "credentialSubject": {
	    "id": "did:pila:testnet:0xedf82c5366eeffcbef566b2edffab102d140f212",
	    "age": 10,
	    "name": "Test Create JSON",
	    "salary": 50000,
	    "department": "Engineering"
	  }
	}`)

	// Empty credentialStatus: nothing to revoke-check; just parse.
	_, err := ParseCredential(credentialJSON)
	assert.NoError(t, err)
}

func TestCheckRevocation_NoStatusFieldJSONCredential(t *testing.T) {
	credentialJSON := []byte(`{
	  "id": "did:nda:testnet:593c544e-6df8-4bfa-bc61-c45b53b07b03",
	  "type": "VerifiableCredential",
	  "issuer": "did:pila:testnet:0xedf82c5366eeffcbef566b2edffab102d140f212",
	  "@context": [
	    "https://www.w3.org/ns/credentials/v2",
	    "https://www.w3.org/ns/credentials/examples/v2"
	  ],
	  "validFrom": "2025-09-25T07:57:04Z",
	  "validUntil": "2026-09-25T07:57:04Z",
	  "credentialSchema": {
	    "id": "https://auth-dev.pila.vn/api/v1/schemas/63a39bc9-b52b-42cb-be7e-28c096d93174",
	    "type": "JsonSchema"
	  },
	  "credentialSubject": {
	    "id": "did:pila:testnet:0xedf82c5366eeffcbef566b2edffab102d140f212",
	    "age": 10,
	    "name": "Test Create JSON",
	    "salary": 50000,
	    "department": "Engineering"
	  }
	}`)

	// No credentialStatus field: nothing to revoke-check; just parse.
	_, err := ParseCredential(credentialJSON)
	assert.NoError(t, err)
}

func TestCheckRevocation_UnknownStatusType_Ignored(t *testing.T) {
	// A credentialStatus with a type other than BitstringStatusListEntry
	// should be silently ignored per PR #213 / issue #99 item 9.
	credentialJSON := []byte(`{
	  "id": "did:nda:testnet:test-unknown-type",
	  "type": "VerifiableCredential",
	  "issuer": "did:pila:testnet:0xedf82c5366eeffcbef566b2edffab102d140f212",
	  "@context": [
	    "https://www.w3.org/ns/credentials/v2"
	  ],
	  "validFrom": "2025-09-25T07:57:04Z",
	  "validUntil": "2026-09-25T07:57:04Z",
	  "credentialStatus": {
	    "type": "StatusList2021Entry",
	    "statusListCredential": "https://example.com/status/0",
	    "statusListIndex": "5",
	    "statusPurpose": "revocation"
	  },
	  "credentialSubject": {
	    "id": "did:pila:testnet:0xedf82c5366eeffcbef566b2edffab102d140f212"
	  }
	}`)

	// Even with WithCheckRevocation + WithVerifyProof, the unknown type is
	// silently skipped — no fetch, no error.
	_, err := ParseCredential(credentialJSON, WithCheckRevocation(), WithLegacyStatusList(), WithVerifyProof(), WithBaseURL("https://auth-dev.pila.vn/api/v1/did"))
	// The proof verify step fails (unsigned), but the revocation check
	// for the unknown type should be skipped. We expect a proof error.
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "proof")
	assert.NotContains(t, err.Error(), "revocation")
}

func TestCheckRevocation_MissingStatusPurpose_Refused(t *testing.T) {
	// A BitstringStatusListEntry without statusPurpose must be refused.
	// We test via checkRevocation directly (unexported but same package test)
	// because parseCredential runs proof verify first.
	data := CredentialData{
		"credentialStatus": map[string]interface{}{
			"type":                 "BitstringStatusListEntry",
			"statusListCredential": "https://example.com/status/0",
			"statusListIndex":      "5",
			// no statusPurpose
		},
	}
	err := checkRevocation(data, &credentialOptions{})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "statusPurpose is required")
}

func TestCheckRevocation_UnsupportedStatusSize_Refused(t *testing.T) {
	data := CredentialData{
		"credentialStatus": map[string]interface{}{
			"type":                 "BitstringStatusListEntry",
			"statusListCredential": "https://example.com/status/0",
			"statusListIndex":      "5",
			"statusPurpose":        "revocation",
			"statusSize":           float64(2),
			"statusMessage":        []interface{}{map[string]interface{}{"status": "0x0", "message": "a"}, map[string]interface{}{"status": "0x1", "message": "b"}, map[string]interface{}{"status": "0x2", "message": "c"}, map[string]interface{}{"status": "0x3", "message": "d"}},
		},
	}
	err := checkRevocation(data, &credentialOptions{})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "statusSize")
	assert.Contains(t, err.Error(), "not supported")
}

func TestCheckRevocation_RevokedJWTCredential(t *testing.T) {
	// auth-dev.pila.vn resolves to a private address; bypass SSRF for this test.
	credentialstatus.SetDefaultHTTPClient(&http.Client{Timeout: 10 * time.Second})
	t.Cleanup(func() { credentialstatus.SetDefaultHTTPClient(nil) })

	revokedJWT := "eyJhbGciOiJFUzI1NksiLCJraWQiOiJkaWQ6bmRhOnRlc3RuZXQ6MHgyMjIxMzdmYjAwOTkxMTViZDBiMDQ0NmM0ZDY2YzgxY2NmNDFlMGJiI2tleS0xIiwidHlwIjoiSldUIn0.eyJleHAiOjE3ODc5OTQxMTEsImlhdCI6MTc1NjQ1ODExMSwiaXNzIjoiZGlkOm5kYTp0ZXN0bmV0OjB4MjIyMTM3ZmIwMDk5MTE1YmQwYjA0NDZjNGQ2NmM4MWNjZjQxZTBiYiIsImp0aSI6ImRpZDpuZGE6dGVzdG5ldDpjOGFjZjdmNC05ZDQzLTRhYjctYWRhOC03NjZmYmU3NTA2ZDMiLCJuYmYiOjE3NTY0NTgxMTEsInN1YiI6ImRpZDpuZGE6dGVzdG5ldDoweDIyMjEzN2ZiMDA5OTExNWJkMGIwNDQ2YzRkNjZjODFjY2Y0MWUwYmIiLCJ2YyI6eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiLCJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvZXhhbXBsZXMvdjIiXSwiY3JlZGVudGlhbFNjaGVtYSI6eyJpZCI6Imh0dHBzOi8vYXV0aC1kZXYucGlsYS52bi9hcGkvdjEvc2NoZW1hcy83MWExNGNlMS1jOGZhLTRkZjQtOTYwYi1lMThiYjYyODJjZWUiLCJ0eXBlIjoiSnNvblNjaGVtYSJ9LCJjcmVkZW50aWFsU3RhdHVzIjp7ImlkIjoiZGlkOm5kYTp0ZXN0bmV0OjB4MjIyMTM3ZmIwMDk5MTE1YmQwYjA0NDZjNGQ2NmM4MWNjZjQxZTBiYi9jcmVkZW50aWFscy9zdGF0dXMvMCMxNSIsInN0YXR1c0xpc3RDcmVkZW50aWFsIjoiaHR0cHM6Ly9hdXRoLWRldi5waWxhLnZuL2FwaS92MS9pc3N1ZXJzL2RpZDpuZGE6dGVzdG5ldDoweDIyMjEzN2ZiMDA5OTExNWJkMGIwNDQ2YzRkNjZjODFjY2Y0MWUwYmIvY3JlZGVudGlhbHMvc3RhdHVzLzAiLCJzdGF0dXNMaXN0SW5kZXgiOiIxNSIsInN0YXR1c1B1cnBvc2UiOiJyZXZvY2F0aW9uIiwidHlwZSI6IkJpdHN0cmluZ1N0YXR1c0xpc3RFbnRyeSJ9LCJjcmVkZW50aWFsU3ViamVjdCI6eyJhZ2UiOjEwLCJkZXBhcnRtZW50IjoiRW5naW5lZXJpbmciLCJpZCI6ImRpZDpuZGE6dGVzdG5ldDoweDIyMjEzN2ZiMDA5OTExNWJkMGIwNDQ2YzRkNjZjODFjY2Y0MWUwYmIiLCJuYW1lIjoiVGVzdCBDcmVhdGUiLCJzYWxhcnkiOjUwMDAwfSwiaWQiOiJkaWQ6bmRhOnRlc3RuZXQ6YzhhY2Y3ZjQtOWQ0My00YWI3LWFkYTgtNzY2ZmJlNzUwNmQzIiwiaXNzdWVyIjoiZGlkOm5kYTp0ZXN0bmV0OjB4MjIyMTM3ZmIwMDk5MTE1YmQwYjA0NDZjNGQ2NmM4MWNjZjQxZTBiYiIsInR5cGUiOiJWZXJpZmlhYmxlQ3JlZGVudGlhbCIsInZhbGlkRnJvbSI6IjIwMjUtMDgtMjlUMDk6MDE6NTFaIiwidmFsaWRVbnRpbCI6IjIwMjYtMDgtMjlUMDk6MDE6NTFaIn19.P5ulGrKwY9KlxwqSN3Bs6aTQSGqS4z--brmJp3XtcTomXe8mse7gD3MHZF8C74V9zvgXV6RIM0vFzqdxzVUfnQ"

	_, err := ParseCredential([]byte(revokedJWT), WithLegacyDocuments(), WithCheckRevocation(), WithLegacyStatusList(), WithVerifyProof(), WithBaseURL("https://auth-dev.pila.vn/api/v1/did"), devTokenLeeway())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "credential status is set for purpose")
}

// devTokenLeeway lets the proof check pass on the dev server's tokens, whose
// exp (2026-08-29T09:01:51Z) has passed and whose key this repo does not hold
// to sign fresh ones. The tests that use it are about the status list.
func devTokenLeeway() CredentialOpt {
	return WithLeeway(time.Since(time.Unix(1787994111, 0)) + time.Hour)
}

func TestCheckRevocation_NotRevokedJWTCredential(t *testing.T) {
	// auth-dev.pila.vn resolves to a private address; bypass SSRF for this test.
	credentialstatus.SetDefaultHTTPClient(&http.Client{Timeout: 10 * time.Second})
	t.Cleanup(func() { credentialstatus.SetDefaultHTTPClient(nil) })

	notRevokedJWT := "eyJhbGciOiJFUzI1NksiLCJraWQiOiJkaWQ6bmRhOnRlc3RuZXQ6MHgyMjIxMzdmYjAwOTkxMTViZDBiMDQ0NmM0ZDY2YzgxY2NmNDFlMGJiI2tleS0xIiwidHlwIjoiSldUIn0.eyJleHAiOjE3ODc5OTQxMTEsImlhdCI6MTc1NjQ1ODExMSwiaXNzIjoiZGlkOm5kYTp0ZXN0bmV0OjB4MjIyMTM3ZmIwMDk5MTE1YmQwYjA0NDZjNGQ2NmM4MWNjZjQxZTBiYiIsImp0aSI6ImRpZDpuZGE6dGVzdG5ldDpjMGExNDU3YS1kYTdmLTRlYTQtOWZmOC0xYTgxMDFhZjViMjAiLCJuYmYiOjE3NTY0NTgxMTEsInN1YiI6ImRpZDpuZGE6dGVzdG5ldDoweDIyMjEzN2ZiMDA5OTExNWJkMGIwNDQ2YzRkNjZjODFjY2Y0MWUwYmIiLCJ2YyI6eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvdjIiLCJodHRwczovL3d3dy53My5vcmcvbnMvY3JlZGVudGlhbHMvZXhhbXBsZXMvdjIiXSwiY3JlZGVudGlhbFNjaGVtYSI6eyJpZCI6Imh0dHBzOi8vYXV0aC1kZXYucGlsYS52bi9hcGkvdjEvc2NoZW1hcy83MWExNGNlMS1jOGZhLTRkZjQtOTYwYi1lMThiYjYyODJjZWUiLCJ0eXBlIjoiSnNvblNjaGVtYSJ9LCJjcmVkZW50aWFsU3RhdHVzIjp7ImlkIjoiZGlkOm5kYTp0ZXN0bmV0OjB4MjIyMTM3ZmIwMDk5MTE1YmQwYjA0NDZjNGQ2NmM4MWNjZjQxZTBiYi9jcmVkZW50aWFscy9zdGF0dXMvMCMxNyIsInN0YXR1c0xpc3RDcmVkZW50aWFsIjoiaHR0cHM6Ly9hdXRoLWRldi5waWxhLnZuL2FwaS92MS9pc3N1ZXJzL2RpZDpuZGE6dGVzdG5ldDoweDIyMjEzN2ZiMDA5OTExNWJkMGIwNDQ2YzRkNjZjODFjY2Y0MWUwYmIvY3JlZGVudGlhbHMvc3RhdHVzLzAiLCJzdGF0dXNMaXN0SW5kZXgiOiIxNyIsInN0YXR1c1B1cnBvc2UiOiJyZXZvY2F0aW9uIiwidHlwZSI6IkJpdHN0cmluZ1N0YXR1c0xpc3RFbnRyeSJ9LCJjcmVkZW50aWFsU3ViamVjdCI6eyJhZ2UiOjEwLCJkZXBhcnRtZW50IjoiRW5naW5lZXJpbmciLCJpZCI6ImRpZDpuZGE6dGVzdG5ldDoweDIyMjEzN2ZiMDA5OTExNWJkMGIwNDQ2YzRkNjZjODFjY2Y0MWUwYmIiLCJuYW1lIjoiVGVzdCBDcmVhdGUiLCJzYWxhcnkiOjUwMDAwfSwiaWQiOiJkaWQ6bmRhOnRlc3RuZXQ6YzBhMTQ1N2EtZGE3Zi00ZWE0LTlmZjgtMWE4MTAxYWY1YjIwIiwiaXNzdWVyIjoiZGlkOm5kYTp0ZXN0bmV0OjB4MjIyMTM3ZmIwMDk5MTE1YmQwYjA0NDZjNGQ2NmM4MWNjZjQxZTBiYiIsInR5cGUiOiJWZXJpZmlhYmxlQ3JlZGVudGlhbCIsInZhbGlkRnJvbSI6IjIwMjUtMDgtMjlUMDk6MDE6NTFaIiwidmFsaWRVbnRpbCI6IjIwMjYtMDgtMjlUMDk6MDE6NTFaIn19.95u0K9WTZdmAr-s7jCTppk75VqpM-vyMZVARhopZBoE418g4T3tT_1UhNZMrgFmPgvEqvLl1xJ-ZvHXqpwMKqw"

	// The dev server still serves the legacy list format. Without
	// WithLegacyStatusList it is refused, because Bitstring Status List v1.0
	// requires the multibase form; with it, it is read.
	_, err := ParseCredential([]byte(notRevokedJWT), WithLegacyDocuments(), WithCheckRevocation(), WithVerifyProof(), WithBaseURL("https://auth-dev.pila.vn/api/v1/did"), devTokenLeeway())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "WithLegacyStatusList")

	_, err = ParseCredential([]byte(notRevokedJWT), WithLegacyDocuments(), WithCheckRevocation(), WithLegacyStatusList(), WithVerifyProof(), WithBaseURL("https://auth-dev.pila.vn/api/v1/did"), devTokenLeeway())
	assert.NoError(t, err)
}

func TestCreateCredentialJWT(t *testing.T) {
	// Initialize the credential package
	Init("https://auth-dev.pila.vn/api/v1/did")

	// Test data
	testIssuerPrivateKey := "e5c9a597b20e13627a3850d38439b61ec9ee7aefd77c7cb6c01dc3866e1db19a"
	issuerDID := "did:nda:testnet:0x8b3b1dee8e00cb95f8b2a1d1a9a7cb8fe7d490ce"
	subjectDID := "did:key:z2dmzD81cgPx8Vki7JbuuMmFYrWPgYoytykUZ3eyqht1j9KbsEYvdrjxMjQ4tpnje9BDBTzuNDP3knn6qLZErzd4bJ5go2CChoPjd5GAH3zpFJP5fuwSk66U5Pq6EhF4nKnHzDnznEP8fX99nZGgwbAh1o7Gj1X52Tdhf7U4KTk66xsA5r"

	// Create credential contents
	credentialContents := CredentialContents{
		Context: []interface{}{
			"https://www.w3.org/ns/credentials/v2",
			"https://www.w3.org/ns/credentials/examples/v2",
		},
		ID:     "urn:uuid:jwt-test-credential-12345678",
		Types:  []string{"VerifiableCredential", "EducationalCredential"},
		Issuer: issuerDID,
		ValidFrom: func() time.Time {
			t, _ := time.Parse(time.RFC3339, "2024-01-01T00:00:00Z")
			return t
		}(),
		// Verify checks the JWT's exp, which carries validUntil.
		ValidUntil: time.Now().Add(24 * time.Hour),
		Subject: []Subject{
			{
				ID: subjectDID,
				CustomFields: map[string]interface{}{
					"name":           "John Doe",
					"degree":         "Bachelor of Science",
					"university":     "Test University",
					"graduationYear": 2023,
				},
			},
		},
		CredentialStatus: []Status{
			{
				ID:              "https://example.org/credentials/status/123",
				Type:            "BitstringStatusListEntry",
				StatusPurpose:   "revocation",
				StatusListIndex: "123",
			},
		},
		Schemas: []Schema{
			{
				ID:   "https://example.org/schemas/educational-credential.json",
				Type: "JsonSchema",
			},
		},
	}

	// Create credential from contents
	credential, err := NewJWTCredential(vc11(credentialContents))
	require.NoError(t, err, "Failed to create credential from contents")

	// Add proof to the credential
	defaultSigner, err := signer.NewDefaultProvider(testIssuerPrivateKey)
	require.NoError(t, err, "NewDefaultProvider failed")

	err = credential.AddProofByProvider(defaultSigner)
	require.NoError(t, err, "Failed to add proof to credential")

	// Serialize the credential to get JWT string
	serialized, err := credential.Serialize()
	require.NoError(t, err, "Failed to serialize credential")
	jwtToken, ok := serialized.(string)
	assert.True(t, ok, "Serialized credential should be a string for JWT")
	assert.NotEmpty(t, jwtToken, "JWT token should not be empty")

	// Verify the JWT token structure (should have 3 parts)
	assert.Equal(t, 3, len(strings.Split(jwtToken, ".")), "JWT should have 3 parts separated by dots")

	// Parse the JWT credential back
	parsedCredential, err := ParseJWTCredential(jwtToken)
	require.NoError(t, err, "Failed to parse JWT credential")
	assert.NotNil(t, parsedCredential, "Parsed credential should not be nil")

	// parsedCredential is already a *JWTCredential (typed parser).
	payloadData, err := parsedCredential.GetContents()
	if err != nil {
		t.Fatalf("GetContents failed: %v", err)
	}
	var payloadMap map[string]interface{}
	err = json.Unmarshal(payloadData, &payloadMap)
	if err != nil {
		t.Fatalf("Failed to unmarshal payload: %v", err)
	}
	assert.Equal(t, credentialContents.ID, payloadMap["id"], "Credential ID should match")
	assert.Equal(t, credentialContents.Issuer, payloadMap["issuer"], "Issuer should match")

	// Verify the credential
	err = credential.Verify()
	require.NoError(t, err, "Failed to verify credential")
}

func TestCredentialSignatureFlows(t *testing.T) {
	// Initialize the credential package
	Init("https://auth-dev.pila.vn/api/v1/did")

	// Test data
	testIssuerPrivateKey := "e5c9a597b20e13627a3850d38439b61ec9ee7aefd77c7cb6c01dc3866e1db19a"
	issuerDID := "did:nda:testnet:0x8b3b1dee8e00cb95f8b2a1d1a9a7cb8fe7d490ce"
	subjectDID := "did:key:z2dmzD81cgPx8Vki7JbuuMmFYrWPgYoytykUZ3eyqht1j9KbsEYvdrjxMjQ4tpnje9BDBTzuNDP3knn6qLZErzd4bJ5go2CChoPjd5GAH3zpFJP5fuwSk66U5Pq6EhF4nKnHzDnznEP8fX99nZGgwbAh1o7Gj1X52Tdhf7U4KTk66xsA5r"

	// Create credential contents
	credentialContents := CredentialContents{
		Context: []interface{}{
			"https://www.w3.org/ns/credentials/v2",
			"https://www.w3.org/ns/credentials/examples/v2",
		},
		ID:     "urn:uuid:signature-test-credential-12345678",
		Types:  []string{"VerifiableCredential", "EducationalCredential"},
		Issuer: issuerDID,
		ValidFrom: func() time.Time {
			t, _ := time.Parse(time.RFC3339, "2024-01-01T00:00:00Z")
			return t
		}(),
		// Verify checks the JWT's exp, which carries validUntil.
		ValidUntil: time.Now().Add(24 * time.Hour),
		Subject: []Subject{
			{
				ID: subjectDID,
				CustomFields: map[string]interface{}{
					"name":           "John Doe",
					"degree":         "Bachelor of Science",
					"university":     "Test University",
					"graduationYear": 2023,
				},
			},
		},
		CredentialStatus: []Status{
			{
				ID:              "https://example.org/credentials/status/123",
				Type:            "BitstringStatusListEntry",
				StatusPurpose:   "revocation",
				StatusListIndex: "123",
			},
		},
		Schemas: []Schema{
			{
				ID:   "https://example.org/schemas/educational-credential.json",
				Type: "JsonSchema",
			},
		},
	}

	t.Run("JSON Credential - AddProof Flow", func(t *testing.T) {
		// Create JSON credential
		credential, err := NewJSONCredential(credentialContents)
		require.NoError(t, err, "Failed to create JSON credential")

		// P-256, not the secp256k1 testnet key: JSON credentials sign with
		// ecdsa-rdfc-2019. The JWT flow below keeps the secp256k1 key.
		p256Signer, opts := p256TestIssuer(t, issuerDID)

		err = credential.AddProofByProvider(p256Signer, opts...)
		require.NoError(t, err, "Failed to add proof to JSON credential")

		// Verify the credential
		err = credential.Verify(opts...)
		require.NoError(t, err, "Failed to verify JSON credential with proof")

		// Serialize and verify it has proof
		serialized, err := credential.Serialize()
		require.NoError(t, err, "Failed to serialize JSON credential")

		// Check that serialized credential contains proof
		credMap, ok := serialized.(map[string]interface{})
		assert.True(t, ok, "Serialized credential should be a map")
		assert.Contains(t, credMap, "proof", "Serialized credential should contain proof")
	})

	t.Run("JWT Credential - AddProof Flow", func(t *testing.T) {
		// Create JWT credential
		credential, err := NewJWTCredential(vc11(credentialContents))
		require.NoError(t, err, "Failed to create JWT credential")

		// Add proof using AddProofByProvider method
		defaultSigner, err := signer.NewDefaultProvider(testIssuerPrivateKey)
		require.NoError(t, err, "NewDefaultProvider failed")

		err = credential.AddProofByProvider(defaultSigner)
		require.NoError(t, err, "Failed to add proof to JWT credential")

		// Serialize to get JWT token
		serialized, err := credential.Serialize()
		require.NoError(t, err, "Failed to serialize JWT credential")

		jwtToken, ok := serialized.(string)
		assert.True(t, ok, "Serialized JWT credential should be a string")
		assert.NotEmpty(t, jwtToken, "JWT token should not be empty")
		assert.Equal(t, 3, len(strings.Split(jwtToken, ".")), "JWT should have 3 parts")
		byteJwkToken, err := json.Marshal(jwtToken)
		if err != nil {
			t.Fatalf("Failed to marshal JWT credential: %v", err)
		}
		// Parse and verify the JWT credential
		parsedCredential, err := ParseCredential(byteJwkToken)
		require.NoError(t, err, "Failed to parse JWT credential")
		assert.NotNil(t, parsedCredential, "Parsed credential should not be nil")

		// verify
		err = parsedCredential.Verify()
		require.NoError(t, err, "Failed to verify JWT credential")
	})

}

func TestCredentialAddProofNilSigner(t *testing.T) {
	issuerDID := "did:nda:testnet:0x8b3b1dee8e00cb95f8b2a1d1a9a7cb8fe7d490ce"
	credentialContents := CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
		ID:      "urn:uuid:nil-signer-test",
		Types:   []string{"VerifiableCredential"},
		Issuer:  issuerDID,
		Subject: []Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{"name": "Alice"}}},
		ValidFrom: func() time.Time {
			t, _ := time.Parse(time.RFC3339, "2024-01-01T00:00:00Z")
			return t
		}(),
	}

	t.Run("JSON", func(t *testing.T) {
		cred, err := NewJSONCredential(credentialContents)
		require.NoError(t, err)

		err = cred.AddProofByProvider(nil)
		assert.Error(t, err)
	})

	t.Run("JWT", func(t *testing.T) {
		cred, err := NewJWTCredential(vc11(credentialContents))
		require.NoError(t, err)

		err = cred.AddProofByProvider(nil)
		assert.Error(t, err)
	})
}

func TestCredential_LegacyExternalSigningFlow(t *testing.T) {
	issuerPriv := "e5c9a597b20e13627a3850d38439b61ec9ee7aefd77c7cb6c01dc3866e1db19a"
	issuerDID := "did:nda:testnet:0x8b3b1dee8e00cb95f8b2a1d1a9a7cb8fe7d490ce"

	contents := CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
		ID:      "urn:uuid:legacy-external-signing",
		Types:   []string{"VerifiableCredential"},
		Issuer:  issuerDID,
		Subject: []Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{"name": "Alice"}}},
		ValidFrom: func() time.Time {
			t, _ := time.Parse(time.RFC3339, "2024-01-01T00:00:00Z")
			return t
		}(),
	}
	// Publish the signer's own key as key-1 and resolve locally, so the header
	// names the key that signs instead of whatever the live DID's latest VM is.
	issuerKey, err := ethcrypto.HexToECDSA(issuerPriv)
	if err != nil {
		t.Fatalf("issuer key: %v", err)
	}
	legacyResolver := WithResolver(verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(issuerDID,
		verificationmethod.NewSecp256k1VM(issuerDID, "key-1", hex.EncodeToString(ethcrypto.FromECDSAPub(&issuerKey.PublicKey))))))

	t.Run("JWT GetSigningInput + AddCustomProof", func(t *testing.T) {
		cred, err := NewJWTCredential(vc11(contents), legacyResolver)
		require.NoError(t, err)

		signingInput, err := cred.GetSigningInput()
		require.NoError(t, err)
		assert.NotEmpty(t, signingInput)

		sig, err := jwt.ES256K.Sign(string(signingInput), issuerPriv)
		require.NoError(t, err)
		assert.NotEmpty(t, sig)

		err = cred.AddCustomProof(&dto.Proof{Signature: sig})
		require.NoError(t, err)

		serialized, err := cred.Serialize()
		require.NoError(t, err)
		jwtToken, ok := serialized.(string)
		assert.True(t, ok)
		assert.Equal(t, 3, len(strings.Split(jwtToken, ".")))
	})

	t.Run("JWT AddCustomProof equals AddProofByProvider", func(t *testing.T) {
		cred1, err := NewJWTCredential(vc11(contents), legacyResolver)
		require.NoError(t, err)
		cred2, err := NewJWTCredential(vc11(contents), legacyResolver)
		require.NoError(t, err)

		defaultSigner, err := signer.NewDefaultProvider(issuerPriv)
		require.NoError(t, err)

		require.NoError(t, cred1.AddProofByProvider(defaultSigner))

		signingInput, err := cred2.GetSigningInput()
		require.NoError(t, err)
		sig, err := jwt.ES256K.Sign(string(signingInput), issuerPriv)
		require.NoError(t, err)
		require.NoError(t, cred2.AddCustomProof(&dto.Proof{Signature: sig}))

		s1, err := cred1.Serialize()
		require.NoError(t, err)
		s2, err := cred2.Serialize()
		require.NoError(t, err)
		assert.Equal(t, s1, s2)
	})

	t.Run("JWT AddCustomProof(nil) errors", func(t *testing.T) {
		cred, err := NewJWTCredential(vc11(contents), legacyResolver)
		require.NoError(t, err)
		assert.Error(t, cred.AddCustomProof(nil))
	})

	t.Run("JSON AddCustomProof attaches proof", func(t *testing.T) {
		cred, err := NewJSONCredential(contents)
		require.NoError(t, err)

		err = cred.AddCustomProof(&dto.Proof{
			Type:               "DataIntegrityProof",
			Created:            "2024-01-01T00:00:00Z",
			VerificationMethod: issuerDID + "#key-1",
			ProofPurpose:       "assertionMethod",
			Cryptosuite:        "ecdsa-rdfc-2019",
			ProofValue:         "zdeadbeef",
		})
		require.NoError(t, err)

		serialized, err := cred.Serialize()
		require.NoError(t, err)
		credMap, ok := serialized.(map[string]interface{})
		assert.True(t, ok)
		assert.Contains(t, credMap, "proof")
	})

	// The proofValue carries the signature; this release issues base58btc only,
	// and an empty value is not "not hex" — it is no signature at all.
	t.Run("JSON AddCustomProof rejects a proofValue that is not base58btc", func(t *testing.T) {
		for name, proofValue := range map[string]string{"hex": "deadbeef", "empty": ""} {
			t.Run(name, func(t *testing.T) {
				cred, err := NewJSONCredential(contents)
				require.NoError(t, err)

				err = cred.AddCustomProof(&dto.Proof{
					Type:               "DataIntegrityProof",
					Created:            "2024-01-01T00:00:00Z",
					VerificationMethod: issuerDID + "#key-1",
					ProofPurpose:       "assertionMethod",
					Cryptosuite:        "ecdsa-rdfc-2019",
					ProofValue:         proofValue,
				})
				assert.ErrorContains(t, err, "base58btc")

				_, err = cred.Serialize()
				assert.Error(t, err, "a rejected proof must not be attached")
			})
		}
	})

	t.Run("JSON AddCustomProof(nil) errors", func(t *testing.T) {
		cred, err := NewJSONCredential(contents)
		require.NoError(t, err)
		assert.Error(t, cred.AddCustomProof(nil))
	})
}

// subjectSchema answers every schema id with the rules the tests below break.
var subjectSchema = WithSchemaLoader(func(string) ([]byte, error) {
	return []byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","properties":{"credentialSubject":{"required":["department"],"properties":{"department":{"type":"string"},"salary":{"type":"number","minimum":0}}}}}`), nil
})

func TestCreateECDSACredentialWithValidateSchema(t *testing.T) {
	issuerDID := "did:nda:testnet:0x084ce14ef7c6e76a5ff3d58c160de7e1d385d9ee"
	schema := Schema{
		ID:   "https://auth-dev.pila.vn/api/v1/schemas/7250251f-141e-47a2-aa5f-a5d3499d30da",
		Type: "JsonSchema",
	}
	credentialContents := CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"},
		Schemas: []Schema{schema},
		Subject: []Subject{Subject{
			ID: "did:nda:testnet:0x78e43d3bd308b0522c8f6fcfb4785d9b841556c8",
			CustomFields: map[string]interface{}{
				"age":        10,
				"department": "Engineering",
				"name":       "Test Create",
				"salary":     50000,
			},
		}},
		ID:         "did:nda:testnet:f5dd72fe-75d3-4a3b-b679-8b9fb5df5177",
		Issuer:     issuerDID,
		Types:      []string{"VerifiableCredential"},
		ValidFrom:  time.Now(),
		ValidUntil: time.Now().Add(time.Hour * 24 * 30),
		CredentialStatus: []Status{
			{
				ID:                   "did:nda:testnet:0x084ce14ef7c6e76a5ff3d58c160de7e1d385d9ee/credentials/status/0#0",
				Type:                 "BitstringStatusListEntry",
				StatusPurpose:        "revocation",
				StatusListIndex:      "0",
				StatusListCredential: "https://auth-dev.pila.vn/api/v1/issuers/did:nda:testnet:0x084ce14ef7c6e76a5ff3d58c160de7e1d385d9ee/credentials/status/0",
			},
		},
	}

	embededCredential, err := NewJSONCredential(credentialContents, WithSchemaValidation(), subjectSchema)
	if err != nil {
		t.Fatalf("Failed to create JSON credential: %v", err)
	}

	// add proof
	p256Signer, opts := p256TestIssuer(t, issuerDID)

	err = embededCredential.AddProofByProvider(p256Signer, opts...)
	if err != nil {
		t.Fatalf("Failed to add proof: %v", err)
	}

	// verify
	err = embededCredential.Verify(append(opts, WithSchemaValidation(), subjectSchema)...)
	if err != nil {
		t.Fatalf("Failed to verify JSON credential: %v", err)
	}
}

// Helper function to create base credential contents with default values
func createBaseCredentialContents(issuerDID string, customFields map[string]interface{}) CredentialContents {
	schema := Schema{
		ID:   "https://auth-dev.pila.vn/api/v1/schemas/7250251f-141e-47a2-aa5f-a5d3499d30da",
		Type: "JsonSchema",
	}

	return CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"},
		Schemas: []Schema{schema},
		Subject: []Subject{Subject{
			ID:           "did:nda:testnet:0x78e43d3bd308b0522c8f6fcfb4785d9b841556c8",
			CustomFields: customFields,
		}},
		ID:         "did:nda:testnet:f5dd72fe-75d3-4a3b-b679-8b9fb5df5177",
		Issuer:     issuerDID,
		Types:      []string{"VerifiableCredential"},
		ValidFrom:  time.Now(),
		ValidUntil: time.Now().Add(time.Hour * 24 * 30),
		CredentialStatus: []Status{
			{
				ID:                   "did:nda:testnet:0x084ce14ef7c6e76a5ff3d58c160de7e1d385d9ee/credentials/status/0#0",
				Type:                 "BitstringStatusListEntry",
				StatusPurpose:        "revocation",
				StatusListIndex:      "0",
				StatusListCredential: "https://auth-dev.pila.vn/api/v1/issuers/did:nda:testnet:0x084ce14ef7c6e76a5ff3d58c160de7e1d385d9ee/credentials/status/0",
			},
		},
	}
}

// Helper function to create valid default custom fields
func createValidCustomFields() map[string]interface{} {
	return map[string]interface{}{
		"age":        10,
		"name":       "Test Create",
		"salary":     50000,
		"department": "Engineering",
	}
}

// Test constants
const (
	testIssuerPrivateKey = "5a369512f8f8a0e6973abd6241ce38103c232966c6153bf8377ac85582812aa4"
	testIssuerDID        = "did:nda:testnet:0x084ce14ef7c6e76a5ff3d58c160de7e1d385d9ee"
)

// secpVMResolver publishes the key of testIssuerPrivateKey as did's key-1, so
// NewJWTCredential can resolve the VM it needs to pick the JWT alg, and Verify
// the one it checks with, without touching the network.
func secpVMResolver(t *testing.T, did string) CredentialOpt {
	t.Helper()
	priv, err := ethcrypto.HexToECDSA(testIssuerPrivateKey)
	if err != nil {
		t.Fatalf("secp256k1 key: %v", err)
	}
	pubHex := hex.EncodeToString(ethcrypto.FromECDSAPub(&priv.PublicKey))
	return WithResolver(verificationmethod.NewStaticResolver(
		verificationmethod.NewDIDDocument(did,
			verificationmethod.NewSecp256k1VM(did, "key-1", pubHex))))
}

// p256TestIssuer returns a P-256 signer plus the options binding it to did's
// key-1 through a static resolver. JSON credentials sign with ecdsa-rdfc-2019,
// which is P-256 only, while the testnet DIDs above publish secp256k1 keys.
func p256TestIssuer(t *testing.T, did string) (signer.SignerProvider, []CredentialOpt) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("p256 keygen: %v", err)
	}
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}
	resolver := verificationmethod.NewStaticResolver(
		verificationmethod.NewDIDDocument(did,
			mustP256VM(t, did, "key-1", &priv.PublicKey)))
	return prov, []CredentialOpt{WithVerificationMethodKey("key-1"), WithResolver(resolver)}
}

func TestCreateJWTCredentialWithValidateSchema(t *testing.T) {
	credentialContents := createBaseCredentialContents(testIssuerDID, createValidCustomFields())

	jwtCredential, err := NewJWTCredential(vc11(credentialContents), WithSchemaValidation(), subjectSchema, secpVMResolver(t, testIssuerDID))
	if err != nil {
		t.Fatalf("Failed to create JWT credential: %v", err)
	}

	// add proof
	defaultSigner, err := signer.NewDefaultProvider(testIssuerPrivateKey)
	if err != nil {
		t.Fatalf("NewDefaultProvider failed: %v", err)
	}

	err = jwtCredential.AddProofByProvider(defaultSigner)
	if err != nil {
		t.Fatalf("Failed to add proof: %v", err)
	}

	// verify
	err = jwtCredential.Verify(WithSchemaValidation(), subjectSchema, secpVMResolver(t, testIssuerDID))
	if err != nil {
		t.Fatalf("Failed to verify JWT credential: %v", err)
	}
}

func TestCreateJWTCredentialWithValidateSchemaFailInvalidFieldValue(t *testing.T) {
	// Invalid field value - negative age
	customFields := map[string]interface{}{
		"name":       "Test Create",
		"salary":     -50000,
		"department": "Engineering",
	}
	credentialContents := createBaseCredentialContents(testIssuerDID, customFields)

	_, err := NewJWTCredential(vc11(credentialContents), WithSchemaValidation(), subjectSchema, secpVMResolver(t, testIssuerDID))
	if err == nil || !strings.Contains(err.Error(), `"/credentialSubject/salary": minimum`) {
		t.Fatalf("invalid field value: err = %v, want the schema's error", err)
	}
}

func TestCreateJWTCredentialWithValidateSchemaFailEmptySubject(t *testing.T) {
	// Create credential with empty subject array
	schema := Schema{
		ID:   "https://auth-dev.pila.vn/api/v1/schemas/7250251f-141e-47a2-aa5f-a5d3499d30da",
		Type: "JsonSchema",
	}
	credentialContents := CredentialContents{
		Context:    []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"},
		Schemas:    []Schema{schema},
		Subject:    []Subject{}, // Empty subject array
		ID:         "did:nda:testnet:f5dd72fe-75d3-4a3b-b679-8b9fb5df5177",
		Issuer:     testIssuerDID,
		Types:      []string{"VerifiableCredential"},
		ValidFrom:  time.Now(),
		ValidUntil: time.Now().Add(time.Hour * 24 * 30),
		CredentialStatus: []Status{
			{
				ID:                   "did:nda:testnet:0x084ce14ef7c6e76a5ff3d58c160de7e1d385d9ee/credentials/status/0#0",
				Type:                 "BitstringStatusListEntry",
				StatusPurpose:        "revocation",
				StatusListIndex:      "0",
				StatusListCredential: "https://auth-dev.pila.vn/api/v1/issuers/did:nda:testnet:0x084ce14ef7c6e76a5ff3d58c160de7e1d385d9ee/credentials/status/0",
			},
		},
	}

	_, err := NewJWTCredential(vc11(credentialContents), WithSchemaValidation(), subjectSchema, secpVMResolver(t, testIssuerDID))
	if err == nil || !strings.Contains(err.Error(), `missing credentialSubject`) {
		t.Fatalf("empty subject: err = %v, want it refused", err)
	}
}

func TestCreateJWTCredentialWithValidateSchemaFailInvalidDepartment(t *testing.T) {
	customFields := map[string]interface{}{
		"age":        10,
		"name":       "Test Create",
		"department": 100,
		"salary":     100000,
	}
	credentialContents := createBaseCredentialContents(testIssuerDID, customFields)

	_, err := NewJWTCredential(vc11(credentialContents), WithSchemaValidation(), subjectSchema, secpVMResolver(t, testIssuerDID))
	if err == nil || !strings.Contains(err.Error(), `"/credentialSubject/department": type`) {
		t.Fatalf("invalid department field: err = %v, want the schema's error", err)
	}
}

func TestCreateJWTCredentialWithValidateSchemaFailInvalidSalaryType(t *testing.T) {
	// Invalid salary type - should be number, not string
	customFields := map[string]interface{}{
		"age":        10,
		"name":       "Test Create",
		"salary":     "not_a_number",
		"department": "Engineering",
	}
	credentialContents := createBaseCredentialContents(testIssuerDID, customFields)

	_, err := NewJWTCredential(vc11(credentialContents), WithSchemaValidation(), subjectSchema, secpVMResolver(t, testIssuerDID))
	if err == nil || !strings.Contains(err.Error(), `"/credentialSubject/salary": type`) {
		t.Fatalf("invalid salary type: err = %v, want the schema's error", err)
	}
}

func TestCreateJWTCredentialWithValidateSchemaFailNegativeSalary(t *testing.T) {
	// Invalid salary value - negative salary
	customFields := map[string]interface{}{
		"age":        10,
		"name":       "Test Create",
		"salary":     -1000,
		"department": "Engineering",
	}
	credentialContents := createBaseCredentialContents(testIssuerDID, customFields)

	_, err := NewJWTCredential(vc11(credentialContents), WithSchemaValidation(), subjectSchema, secpVMResolver(t, testIssuerDID))
	if err == nil || !strings.Contains(err.Error(), `"/credentialSubject/salary": minimum`) {
		t.Fatalf("negative salary: err = %v, want the schema's error", err)
	}
}

func TestSerializeJSONCredential(t *testing.T) {
	// create a json credential
	credentialContents := createBaseCredentialContents(testIssuerDID, createValidCustomFields())
	jsonCredential, err := NewJSONCredential(credentialContents, WithSchemaValidation(), subjectSchema)
	if err != nil {
		t.Fatalf("Failed to create JSON credential: %v", err)
	}
	// add proof
	p256Signer, opts := p256TestIssuer(t, testIssuerDID)

	err = jsonCredential.AddProofByProvider(p256Signer, opts...)
	if err != nil {
		t.Fatalf("Failed to add proof: %v", err)
	}
	// serialize the credential
	serialized, err := jsonCredential.Serialize()
	if err != nil {
		t.Fatalf("Failed to serialize JSON credential: %v", err)
	}
	// serialized must be a json object
	bytes, err := json.Marshal(serialized)
	if err != nil {
		t.Fatalf("Failed to marshal JSON credential: %v", err)
	}
	assert.True(t, json.Valid(bytes), "Serialized credential must be a json object")
}

// A selective path may name a single array element: emails[1] becomes a
// {"...": digest} placeholder in the signed payload, and the disclosure puts it
// back. Moved here from the VC 1.1 path, which no longer carries SD (#100).
func TestNewJOSECredential_WithSDSelectivePaths_ArrayElement(t *testing.T) {
	vcc := CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"},
		ID:      "urn:uuid:array",
		Issuer:  "did:example:issuer",
		Types:   []string{"VerifiableCredential"},
		Subject: []Subject{
			{
				ID: "did:example:subject1",
				CustomFields: map[string]interface{}{
					"emails": []interface{}{"a@example.com", "b@example.com", "c@example.com"},
				},
			},
		},
		ValidFrom:  time.Now(),
		ValidUntil: time.Now().Add(24 * time.Hour),
	}

	selectivePaths := []string{"credentialSubject.emails[1]"}

	prov, issuerOpts := p256TestIssuer(t, "did:example:issuer")
	cred, err := NewJOSECredential(vcc, append(issuerOpts, WithSDSelectivePaths(selectivePaths))...)
	require.NoError(t, err)
	assert.NotNil(t, cred)

	if err := cred.AddProofByProvider(prov); err != nil {
		t.Fatalf("sign: %v", err)
	}
	serialized, err := cred.Serialize()
	require.NoError(t, err)

	s, ok := serialized.(string)
	if !ok {
		t.Fatalf("expected serialized credential to be string, got %T", serialized)
	}

	// Inspect issuer-signed JWT payload to ensure emails[1] is hidden via placeholder.
	parts := strings.SplitN(s, "~", 2)
	if len(parts) < 2 {
		t.Fatalf("expected SD-JWT with disclosures, got %q", s)
	}
	jwtPart := parts[0]

	segs := strings.Split(jwtPart, ".")
	if len(segs) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(segs))
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(segs[1])
	require.NoError(t, err)

	var payload map[string]interface{}
	err = json.Unmarshal(payloadBytes, &payload)
	require.NoError(t, err)

	// vc+sd-jwt carries the credential as the payload itself, no vc wrapper.
	csAny, ok := payload["credentialSubject"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected credentialSubject map in the payload")
	}

	rawEmails, ok := csAny["emails"]
	if !ok {
		t.Fatalf("expected emails in credentialSubject")
	}
	emailsArr, ok := rawEmails.([]interface{})
	if !ok {
		t.Fatalf("expected emails to be array, got %T", rawEmails)
	}
	if len(emailsArr) != 3 {
		t.Fatalf("expected 3 emails elements, got %d", len(emailsArr))
	}
	if _, isPlaceholder := emailsArr[1].(map[string]interface{}); !isPlaceholder {
		t.Fatalf("expected emails[1] to be SD-JWT placeholder, got %T", emailsArr[1])
	}

	assert.True(t, sdjwt.IsSDJWT(s), "expected SD-JWT format")

	parsed, err := ParseCredential([]byte(s))
	require.NoError(t, err)

	joseCred, ok := parsed.(*JOSECredential)
	assert.True(t, ok, "expected parsed credential to be JOSECredential")

	payloadBytes2, err := joseCred.GetContents()
	require.NoError(t, err)

	var m2 map[string]interface{}
	err = json.Unmarshal(payloadBytes2, &m2)
	require.NoError(t, err)

	cs2, ok := m2["credentialSubject"].(map[string]interface{})
	assert.True(t, ok)

	emails2, ok := cs2["emails"].([]interface{})
	assert.True(t, ok)
	assert.Equal(t, []interface{}{"a@example.com", "b@example.com", "c@example.com"}, emails2)
}

// A selective path may reach inside a nested object: profile.name is withheld
// through an _sd array inside profile, and the rest of profile stays visible.
// Moved here from the VC 1.1 path, which no longer carries SD (#100).
func TestNewJOSECredential_WithSDSelectivePaths_RecursiveObject(t *testing.T) {
	vcc := CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"},
		ID:      "urn:uuid:recursive",
		Issuer:  "did:example:issuer",
		Types:   []string{"VerifiableCredential"},
		Subject: []Subject{
			{
				ID: "did:example:subject1",
				CustomFields: map[string]interface{}{
					"profile": map[string]interface{}{
						"name": "Alice",
						"age":  float64(30),
					},
				},
			},
		},
		ValidFrom:  time.Now(),
		ValidUntil: time.Now().Add(24 * time.Hour),
	}

	selectivePaths := []string{"credentialSubject.profile.name"}

	prov, issuerOpts := p256TestIssuer(t, "did:example:issuer")
	cred, err := NewJOSECredential(vcc, append(issuerOpts, WithSDSelectivePaths(selectivePaths))...)
	require.NoError(t, err)
	assert.NotNil(t, cred)

	if err := cred.AddProofByProvider(prov); err != nil {
		t.Fatalf("sign: %v", err)
	}
	serialized, err := cred.Serialize()
	require.NoError(t, err)

	s, ok := serialized.(string)
	if !ok {
		t.Fatalf("expected serialized credential to be string, got %T", serialized)
	}

	// Inspect issuer-signed JWT payload to ensure profile.name is hidden.
	parts := strings.SplitN(s, "~", 2)
	if len(parts) < 2 {
		t.Fatalf("expected SD-JWT with disclosures, got %q", s)
	}
	jwtPart := parts[0]

	segs := strings.Split(jwtPart, ".")
	if len(segs) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(segs))
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(segs[1])
	require.NoError(t, err)

	var payload map[string]interface{}
	err = json.Unmarshal(payloadBytes, &payload)
	require.NoError(t, err)

	// vc+sd-jwt carries the credential as the payload itself, no vc wrapper.
	csAny, ok := payload["credentialSubject"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected credentialSubject map in the payload")
	}

	rawProfile, ok := csAny["profile"]
	if !ok {
		t.Fatalf("expected profile in credentialSubject")
	}
	profile, ok := rawProfile.(map[string]interface{})
	if !ok {
		t.Fatalf("expected profile to be object, got %T", rawProfile)
	}

	if _, has := profile["name"]; has {
		t.Fatalf("expected profile.name to be hidden in issuer-signed JWT payload")
	}
	if _, has := profile["_sd"]; !has {
		t.Fatalf("expected profile to contain _sd digests")
	}

	assert.True(t, sdjwt.IsSDJWT(s), "expected SD-JWT format")

	parsed, err := ParseCredential([]byte(s))
	require.NoError(t, err)

	joseCred, ok := parsed.(*JOSECredential)
	assert.True(t, ok, "expected parsed credential to be JOSECredential")

	payloadBytes2, err := joseCred.GetContents()
	require.NoError(t, err)

	var m2 map[string]interface{}
	err = json.Unmarshal(payloadBytes2, &m2)
	require.NoError(t, err)

	cs2, ok := m2["credentialSubject"].(map[string]interface{})
	assert.True(t, ok)

	profile2, ok := cs2["profile"].(map[string]interface{})
	assert.True(t, ok)

	assert.Equal(t, "Alice", profile2["name"])
	assert.Equal(t, float64(30), profile2["age"])
}

// The holder side of a vc+sd-jwt credential: split the token, re-present a
// subset, and check the verifier sees only what was disclosed. Moved here from
// the VC 1.1 path, which no longer carries SD (#100).
func TestJOSECredential_SDJWTHolderFlow(t *testing.T) {
	vcc := CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"},
		ID:      "urn:uuid:holder-test",
		Issuer:  "did:example:issuer",
		Types:   []string{"VerifiableCredential"},
		Subject: []Subject{
			{
				ID: "did:example:subject1",
				CustomFields: map[string]interface{}{
					"firstname": "Alice",
					"email":     "alice@example.com",
				},
			},
		},
		ValidFrom:  time.Now(),
		ValidUntil: time.Now().Add(24 * time.Hour),
	}
	selectivePaths := []string{"credentialSubject.firstname", "credentialSubject.email"}

	prov, issuerOpts := p256TestIssuer(t, "did:example:issuer")
	cred, err := NewJOSECredential(vcc, append(issuerOpts, WithSDSelectivePaths(selectivePaths))...)
	require.NoError(t, err)
	if err := cred.AddProofByProvider(prov); err != nil {
		t.Fatalf("sign: %v", err)
	}
	serialized, err := cred.Serialize()
	require.NoError(t, err)
	s, ok := serialized.(string)
	assert.True(t, ok)
	assert.True(t, sdjwt.IsSDJWT(s), "expected SD-JWT format")

	parsed, err := sdjwt.Parse(s)
	require.NoError(t, err)

	disclosures := parsed.Disclosures
	assert.Len(t, disclosures, 2, "expected two disclosures (firstname, email)")
	// The holder picks a disclosure by its name, not by its position.
	for _, d := range parsed.DecodedDisclosures {
		if d.FieldName == "firstname" {
			disclosures = []string{d.Disclosure}
		}
	}
	require.Len(t, disclosures, 1)

	issuerJWT := parsed.BaseJWT
	assert.NotEmpty(t, issuerJWT)
	assert.True(t, sdjwt.IsSDJWT(issuerJWT+"~"+disclosures[0]+"~"), "issuer JWT should form valid SD-JWT with disclosures")

	presentation := sdjwt.BuildSDJWTPresentation(issuerJWT, []string{disclosures[0]})
	assert.True(t, sdjwt.IsSDJWT(presentation))

	parsedPres, err := ParseCredential([]byte(presentation))
	require.NoError(t, err)
	contents, err := parsedPres.GetContents()
	require.NoError(t, err)
	var m map[string]interface{}
	err = json.Unmarshal(contents, &m)
	require.NoError(t, err)
	cs, ok := m["credentialSubject"].(map[string]interface{})
	assert.True(t, ok)
	assert.Equal(t, "Alice", cs["firstname"])
	_, hasEmail := cs["email"]
	assert.False(t, hasEmail, "Holder chose not to disclose email; verifier should not see it")

	// Revealing nothing is still an SD-JWT presentation, so it keeps the "~"
	// terminator. It used to come back as a bare JWT, which IsSDJWT does not
	// recognise — and the parser then skipped reconstruction and handed the
	// verifier a credentialSubject with the raw _sd digest array still in it.
	emptyPres := sdjwt.BuildSDJWTPresentation(issuerJWT, nil)
	assert.Equal(t, issuerJWT+"~", emptyPres)
	assert.True(t, sdjwt.IsSDJWT(emptyPres))

	parsedEmpty, err := ParseCredential([]byte(emptyPres))
	require.NoError(t, err)
	emptyContents, err := parsedEmpty.GetContents()
	require.NoError(t, err)
	var em map[string]interface{}
	require.NoError(t, json.Unmarshal(emptyContents, &em))
	emptyCS, ok := em["credentialSubject"].(map[string]interface{})
	assert.True(t, ok)
	for _, k := range []string{"firstname", "email", "_sd"} {
		_, has := emptyCS[k]
		assert.False(t, has, "credentialSubject must not carry %q when nothing was disclosed", k)
	}
	_, hasAlg := em["_sd_alg"]
	assert.False(t, hasAlg, "_sd_alg is SD-JWT machinery, not a credential property")

	// The same flow through the methods a holder actually calls: list what the
	// token can disclose, then present one of them.
	holderCred, err := ParseJOSECredential(s)
	require.NoError(t, err)
	decoded, err := holderCred.DecodedDisclosures()
	require.NoError(t, err)
	assert.Len(t, decoded, 2, "expected two disclosures (firstname, email)")
	var firstnameDisclosure string
	for _, d := range decoded {
		if d.FieldName == "firstname" {
			firstnameDisclosure = d.Disclosure
		}
	}
	assert.NotEmpty(t, firstnameDisclosure, "expected a disclosure for firstname")

	presented, err := holderCred.Present([]string{firstnameDisclosure})
	require.NoError(t, err)
	presentedContents, err := presented.GetContents()
	require.NoError(t, err)
	var pm map[string]interface{}
	require.NoError(t, json.Unmarshal(presentedContents, &pm))
	presentedCS, ok := pm["credentialSubject"].(map[string]interface{})
	assert.True(t, ok)
	assert.Equal(t, "Alice", presentedCS["firstname"])
	_, hasPresentedEmail := presentedCS["email"]
	assert.False(t, hasPresentedEmail, "email was not presented; the verifier must not see it")
}

// Decoy digests can pad an array as well as an object. Moved here from the VC
// 1.1 path, which no longer carries SD (#100).
func TestJOSECredential_WithSDDecoyDigests_Array(t *testing.T) {
	vcc := CredentialContents{
		Context: []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"},
		ID:      "urn:uuid:decoy-test-array",
		Issuer:  "did:example:issuer",
		Types:   []string{"VerifiableCredential"},
		Subject: []Subject{
			{
				ID: "did:example:subject1",
				CustomFields: map[string]interface{}{
					"emails": []interface{}{"alice@example.com", "alice@work.com"},
				},
			},
		},
		ValidFrom:  time.Now(),
		ValidUntil: time.Now().Add(24 * time.Hour),
	}

	// Issue SD-JWT with selective disclosure on first email and decoy on second
	prov, issuerOpts := p256TestIssuer(t, "did:example:issuer")
	cred, err := NewJOSECredential(vcc, append(issuerOpts,
		WithSDSelectivePaths([]string{"credentialSubject.emails[0]"}),
		WithSDDecoyDigests([]Decoy{
			{Path: "credentialSubject.emails[1]", Count: 1},
		}),
	)...)
	if err != nil {
		t.Fatalf("new credential: %v", err)
	}
	if err := cred.AddProofByProvider(prov); err != nil {
		t.Fatalf("sign: %v", err)
	}

	disclosures, err := cred.DecodedDisclosures()
	if err != nil {
		t.Fatalf("decode disclosures: %v", err)
	}
	if len(disclosures) != 1 {
		t.Fatalf("got %d disclosures, want 1: a decoy must not carry a disclosure", len(disclosures))
	}

	serialized, err := cred.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	issuerJWT := strings.Split(serialized.(string), "~")[0]
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(issuerJWT, ".")[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var payload struct {
		CredentialSubject struct {
			Emails []interface{} `json:"emails"`
		} `json:"credentialSubject"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}

	// One digest for emails[0], the plain emails[1], and one decoy digest.
	emails := payload.CredentialSubject.Emails
	if len(emails) != 3 {
		t.Fatalf("emails = %v, want 3 elements", emails)
	}
	var digests int
	for _, e := range emails {
		if m, ok := e.(map[string]interface{}); ok {
			if _, ok := m["..."]; ok {
				digests++
			}
		}
	}
	if digests != 2 {
		t.Fatalf("got %d array digests, want 2 (one disclosed, one decoy)", digests)
	}
}

// TestJWTCredential_VerifyNamesAMissingSignature keeps the unsigned branch of
// JWTCredential.Verify covered: a token built but never signed is reported as
// such, not as a failed signature check.
func TestJWTCredential_VerifyNamesAMissingSignature(t *testing.T) {
	const did = "did:example:unsigned"
	_, opts := p256TestIssuer(t, did)
	cred, err := NewJWTCredential(CredentialContents{
		Context:   []interface{}{"https://www.w3.org/2018/credentials/v1"},
		ID:        "urn:uuid:unsigned",
		Issuer:    did,
		Types:     []string{"VerifiableCredential"},
		ValidFrom: time.Now().Add(-time.Hour),
		Subject:   []Subject{{ID: "did:example:subject"}},
	}, opts...)
	if err != nil {
		t.Fatalf("new credential: %v", err)
	}
	err = cred.Verify(opts...)
	if err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("error = %v, want it to name the missing signature", err)
	}
}

// TestExtractField tests the ExtractField method for both JWT and JSON credentials
func TestExtractField(t *testing.T) {
	// Test with JSONCredential
	jsonCred := `{
		"@context": ["https://www.w3.org/2018/credentials/v1"],
		"id": "urn:uuid:extract-test",
		"type": ["VerifiableCredential"],
		"issuer": "did:example:issuer",
		"credentialSubject": {
			"id": "did:example:subject",
			"name": "John Doe",
			"age": 30,
			"address": {
				"city": "Hanoi",
				"country": "Vietnam"
			},
			"emails": ["john@example.com", "john@work.com"]
		}
	}`

	cred, err := ParseCredential([]byte(jsonCred))
	require.NoError(t, err)

	// Test extracting top-level field
	name := cred.ExtractField("credentialSubject.name")
	assert.Equal(t, "John Doe", name)

	// Test extracting nested field
	city := cred.ExtractField("credentialSubject.address.city")
	assert.Equal(t, "Hanoi", city)

	// Test extracting array element (not supported, should return nil for now)
	email := cred.ExtractField("credentialSubject.emails[0]")
	assert.Nil(t, email) // Current implementation doesn't support array index

	// Test extracting non-existent field
	notExist := cred.ExtractField("credentialSubject.nonexistent")
	assert.Nil(t, notExist)

	// Test with nested path that doesn't exist
	notExistNested := cred.ExtractField("credentialSubject.address.zipcode")
	assert.Nil(t, notExistNested)

	// Test with JWT credential
	vcc := CredentialContents{
		Context: []interface{}{"https://www.w3.org/2018/credentials/v1"},
		ID:      "urn:uuid:jwt-extract-test",
		Issuer:  "did:example:issuer",
		Types:   []string{"VerifiableCredential"},
		Subject: []Subject{
			{
				ID: "did:example:subject1",
				CustomFields: map[string]interface{}{
					"name":    "Alice",
					"age":     float64(25),
					"address": map[string]interface{}{"city": "HoChiMinh"},
				},
			},
		},
		ValidFrom:  time.Now(),
		ValidUntil: time.Now().Add(24 * time.Hour),
	}

	jwtCred, err := NewJWTCredential(vc11(vcc), WithVerificationMethodKey("key-1"), secpVMResolver(t, "did:example:issuer"))
	require.NoError(t, err)

	// Test extracting from JWT credential
	jwtName := jwtCred.ExtractField("credentialSubject.name")
	assert.Equal(t, "Alice", jwtName)

	jwtCity := jwtCred.ExtractField("credentialSubject.address.city")
	assert.Equal(t, "HoChiMinh", jwtCity)

	// Test non-existent field on JWT credential
	jwtNotExist := jwtCred.ExtractField("credentialSubject.email")
	assert.Nil(t, jwtNotExist)
}

// TestExtractField_EdgeCases tests edge cases for ExtractField
func TestExtractField_EdgeCases(t *testing.T) {
	jsonCred := `{
		"@context": ["https://www.w3.org/2018/credentials/v1"],
		"id": "urn:uuid:edge-test",
		"type": ["VerifiableCredential"],
		"issuer": "did:example:issuer",
		"credentialSubject": {
			"id": "did:example:subject"
		}
	}`

	cred, err := ParseCredential([]byte(jsonCred))
	require.NoError(t, err)

	// Test empty path
	emptyPath := cred.ExtractField("")
	assert.Nil(t, emptyPath)

	// Test single-level path on root
	id := cred.ExtractField("id")
	assert.Equal(t, "urn:uuid:edge-test", id)

	// An empty document is not a credential; parsing rejects it.
	_, err = ParseCredential([]byte(`{}`))
	assert.Error(t, err)

	// ExtractField on an empty credential still yields nil rather than panics.
	emptyCred := &JSONCredential{credentialData: CredentialData{}}
	assert.Nil(t, emptyCred.ExtractField("any.path"))
}

func TestGetOptions_Defaults(t *testing.T) {
	opts := getOptions()

	assert.False(t, opts.isValidateSchema)
	assert.False(t, opts.isVerifyProof)
	assert.False(t, opts.isCheckExpiration)
	assert.False(t, opts.isCheckRevocation)
	assert.Equal(t, config.BaseURL, opts.didBaseURL)
	// No kid pinned: signing resolves the DID and picks the default VM.
	assert.Equal(t, "", opts.verificationMethodKey)
	assert.Nil(t, opts.loadedSchemaLoader)
	assert.NotNil(t, opts.resolver, "default resolver should not be nil")
}

func TestGetOptions_WithBaseURLAndVerificationMethodKey(t *testing.T) {
	opts := getOptions(
		WithBaseURL("https://custom.example/did"),
		WithVerificationMethodKey("key-custom"),
	)

	assert.Equal(t, "https://custom.example/did", opts.didBaseURL)
	assert.Equal(t, "key-custom", opts.verificationMethodKey)
}

func TestGetOptions_WithResolverOverridesDefault(t *testing.T) {
	// Simple sanity check that WithResolver compiles and does not panic
	// when provided a nil resolver. Behaviour is implementation-defined.
	opts := getOptions(WithResolver(nil))
	assert.NotNil(t, opts.resolver)
	assert.Equal(t, config.BaseURL, opts.didBaseURL)
}

func TestValidateCredential_WithCustomSchemaLoader_Succeeds(t *testing.T) {
	// Minimal credential that satisfies validateCredential's required keys.
	cred := CredentialData{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":     []interface{}{"VerifiableCredential"},
		"issuer":   "did:example:issuer",
		"credentialSubject": map[string]interface{}{
			"id": "did:example:123",
		},
		"credentialSchema": map[string]interface{}{
			"id":   "https://example.org/schema/1",
			"type": "JsonSchema",
		},
	}

	// Schema that accepts any object.
	schemaJSON := []byte(`{"type":"object"}`)

	opts := getOptions(
		WithSchemaValidation(),
		WithSchemaLoader(func(schemaID string) ([]byte, error) {
			assert.Equal(t, "https://example.org/schema/1", schemaID)
			return schemaJSON, nil
		}),
	)

	err := validateCredential(cred, opts)
	require.NoError(t, err)
}

func TestValidateCredential_WithCustomSchemaLoader_EmptySchemaFails(t *testing.T) {
	cred := CredentialData{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":     []interface{}{"VerifiableCredential"},
		"issuer":   "did:example:issuer",
		"credentialSubject": map[string]interface{}{
			"id": "did:example:123",
		},
		"credentialSchema": map[string]interface{}{
			"id":   "https://example.org/schema/1",
			"type": "JsonSchema",
		},
	}

	opts := getOptions(
		WithSchemaValidation(),
		WithSchemaLoader(func(schemaID string) ([]byte, error) {
			return []byte{}, nil
		}),
	)

	err := validateCredential(cred, opts)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "schema is empty")
}

func TestJSONCredentialHash_RequiresProof(t *testing.T) {
	contents := createBaseCredentialContents(testIssuerDID, createValidCustomFields())
	cred, err := NewJSONCredential(contents)
	require.NoError(t, err)

	_, err = cred.Hash()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "must have proof")
}

func TestJSONCredentialHash_Deterministic(t *testing.T) {
	cred := newSignedJSONCredential(t)

	h1, err := cred.Hash()
	require.NoError(t, err)
	h2, err := cred.Hash()
	require.NoError(t, err)

	assert.Equal(t, h1, h2, "hash must be deterministic")
	assert.Len(t, h1, 64, "SHA-256 hex must be 64 chars")
	_, err = hex.DecodeString(h1)
	require.NoError(t, err, "hash must be valid hex")
}

func TestJSONCredentialHash_StableAcrossSerializeParseRoundTrip(t *testing.T) {
	cred := newSignedJSONCredential(t)

	h1, err := cred.Hash()
	require.NoError(t, err)

	serialized, err := cred.Serialize()
	require.NoError(t, err)
	raw, err := json.Marshal(serialized)
	require.NoError(t, err)

	parsed, err := ParseJSONCredential(raw)
	require.NoError(t, err)

	h2, err := parsed.Hash()
	require.NoError(t, err)

	assert.Equal(t, h1, h2, "hash must survive serialize/parse round trip")
}

// Hash keeps the legacy full-document digest for hex proofs (already anchored
// on chain) and switches to the Data Integrity canonicalizer for multibase
// proofs, so the two must differ for a body that carries numbers.
func TestJSONCredentialHash_SelectsCanonicalizerByProofFormat(t *testing.T) {
	legacyJSON := []byte(`{
		"@context": ["https://www.w3.org/ns/credentials/v2"],
		"id": "urn:uuid:1234",
		"type": ["VerifiableCredential"],
		"issuer": "did:example:issuer",
		"credentialSubject": {"id": "did:example:subject1", "age": 10},
		"proof": {"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "created": "2025-08-05T10:00:00Z", "proofPurpose": "assertionMethod", "verificationMethod": "did:example:issuer#key-1", "proofValue": "abab"}
	}`)
	legacy, err := ParseJSONCredential(legacyJSON)
	require.NoError(t, err)
	got, err := legacy.Hash()
	require.NoError(t, err)
	want, err := (*jsonmap.JSONMap)(&legacy.credentialData).CanonicalizeFull()
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(want), got, "hex proof must keep the legacy CanonicalizeFull digest")

	modern := newSignedJSONCredential(t).(*JSONCredential)
	got, err = modern.Hash()
	require.NoError(t, err)
	legacyDigest, err := (*jsonmap.JSONMap)(&modern.credentialData).CanonicalizeFull()
	require.NoError(t, err)
	assert.NotEqual(t, hex.EncodeToString(legacyDigest), got, "z proof must not use the legacy canonicalizer")
}

func TestJSONCredentialHash_IndependentOfKeyOrder(t *testing.T) {
	jsonA := []byte(`{
		"@context": ["https://www.w3.org/ns/credentials/v2"],
		"id": "urn:uuid:1234",
		"type": ["VerifiableCredential"],
		"issuer": "did:example:issuer",
		"validFrom": "2025-08-05T10:00:00Z",
		"credentialSubject": {"id": "did:example:subject1", "name": "John Doe"},
		"proof": {"type": "EcdsaSecp256k1Signature2019", "created": "2025-08-05T10:00:00Z", "proofPurpose": "assertionMethod", "verificationMethod": "did:example:issuer#key-1", "proofValue": "abc123"}
	}`)
	// Same content, different key order.
	jsonB := []byte(`{
		"proof": {"proofValue": "abc123", "verificationMethod": "did:example:issuer#key-1", "proofPurpose": "assertionMethod", "created": "2025-08-05T10:00:00Z", "type": "EcdsaSecp256k1Signature2019"},
		"credentialSubject": {"name": "John Doe", "id": "did:example:subject1"},
		"validFrom": "2025-08-05T10:00:00Z",
		"issuer": "did:example:issuer",
		"type": ["VerifiableCredential"],
		"id": "urn:uuid:1234",
		"@context": ["https://www.w3.org/ns/credentials/v2"]
	}`)

	credA, err := ParseJSONCredential(jsonA)
	require.NoError(t, err)
	credB, err := ParseJSONCredential(jsonB)
	require.NoError(t, err)

	hA, err := credA.Hash()
	require.NoError(t, err)
	hB, err := credB.Hash()
	require.NoError(t, err)

	assert.Equal(t, hA, hB, "hash must be independent of JSON key order")
}

func TestJSONCredentialHash_IncludesProof(t *testing.T) {
	cred := newSignedJSONCredential(t)

	h1, err := cred.Hash()
	require.NoError(t, err)

	// Same credential with a tampered proofValue must hash differently.
	serialized, err := cred.Serialize()
	require.NoError(t, err)
	m, ok := serialized.(map[string]interface{})
	assert.True(t, ok)

	proof, ok := m["proof"].(map[string]interface{})
	assert.True(t, ok, "expected proof to be a map, got %T", m["proof"])
	proof["proofValue"] = "zdeadbeef"

	raw, err := json.Marshal(m)
	require.NoError(t, err)
	tampered, err := ParseJSONCredential(raw)
	require.NoError(t, err)

	h2, err := tampered.Hash()
	require.NoError(t, err)

	assert.NotEqual(t, h1, h2, "hash must change when proof changes")
}

func TestJWTCredentialHash_MatchesSerializedString(t *testing.T) {
	cred := newSignedJWTCredential(t)

	serialized, err := cred.Serialize()
	require.NoError(t, err)
	jwtStr, ok := serialized.(string)
	assert.True(t, ok)

	expected := sha256.Sum256([]byte(jwtStr))

	h, err := cred.Hash()
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(expected[:]), h)
}

func TestJWTCredentialHash_StableAcrossSerializeParseRoundTrip(t *testing.T) {
	cred := newSignedJWTCredential(t)

	h1, err := cred.Hash()
	require.NoError(t, err)

	serialized, err := cred.Serialize()
	require.NoError(t, err)

	parsed, err := ParseJWTCredential(serialized.(string))
	require.NoError(t, err)

	h2, err := parsed.Hash()
	require.NoError(t, err)

	assert.Equal(t, h1, h2, "hash must survive serialize/parse round trip")
}

func TestJWTCredentialHash_RequiresSignature(t *testing.T) {
	contents := createBaseCredentialContents(testIssuerDID, createValidCustomFields())
	cred, err := NewJWTCredential(vc11(contents), WithVerificationMethodKey("key-1"))
	require.NoError(t, err)

	// Unsigned: must error.
	_, err = cred.Hash()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "must be signed")

	// Signed: must succeed.
	err = cred.AddProofByProvider(newTestSigner(t))
	require.NoError(t, err)

	h, err := cred.Hash()
	require.NoError(t, err)
	assert.Len(t, h, 64)
}

func newTestSigner(t *testing.T) *signer.DefaultProvider {
	t.Helper()
	s, err := signer.NewDefaultProvider(testIssuerPrivateKey)
	if err != nil {
		t.Fatalf("NewDefaultProvider failed: %v", err)
	}
	return s
}

func newSignedJSONCredential(t *testing.T) Credential {
	t.Helper()
	contents := createBaseCredentialContents(testIssuerDID, createValidCustomFields())
	cred, err := NewJSONCredential(contents)
	if err != nil {
		t.Fatalf("NewJSONCredential failed: %v", err)
	}
	p256Signer, opts := p256TestIssuer(t, testIssuerDID)
	if err := cred.AddProofByProvider(p256Signer, opts...); err != nil {
		t.Fatalf("AddProofByProvider failed: %v", err)
	}
	return cred
}

func newSignedJWTCredential(t *testing.T) Credential {
	t.Helper()
	contents := createBaseCredentialContents(testIssuerDID, createValidCustomFields())
	cred, err := NewJWTCredential(vc11(contents), WithVerificationMethodKey("key-1"))
	if err != nil {
		t.Fatalf("NewJWTCredential failed: %v", err)
	}
	if err := cred.AddProofByProvider(newTestSigner(t)); err != nil {
		t.Fatalf("AddProofByProvider failed: %v", err)
	}
	return cred
}

func TestSerializeCredentialContents_TermsOfUse(t *testing.T) {
	baseContents := func() CredentialContents {
		return CredentialContents{
			Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
			ID:      "urn:uuid:1234",
			Issuer:  "did:example:issuer",
			Types:   []string{"VerifiableCredential"},
			Subject: []Subject{{ID: "did:example:holder"}},
		}
	}

	t.Run("omitted when empty", func(t *testing.T) {
		vcc := baseContents()

		out, err := serializeCredentialContents(&vcc)
		require.NoError(t, err)

		_, present := out["termsOfUse"]
		assert.False(t, present, "termsOfUse must be absent when no entries are set")
	})

	t.Run("single entry stays an array", func(t *testing.T) {
		vcc := baseContents()
		vcc.TermsOfUse = []TermsOfUse{{Type: "PresentationRequiredPolicy"}}

		out, err := serializeCredentialContents(&vcc)
		require.NoError(t, err)

		terms, ok := out["termsOfUse"].([]CredentialData)
		assert.True(t, ok, "termsOfUse must serialize to an array, got %T", out["termsOfUse"])
		assert.Len(t, terms, 1)
		assert.Equal(t, CredentialData{"type": "PresentationRequiredPolicy"}, terms[0])
	})

	t.Run("optional id is carried through", func(t *testing.T) {
		vcc := baseContents()
		vcc.TermsOfUse = []TermsOfUse{{
			ID:   "https://example.com/policies/credential/4",
			Type: "IssuerPolicy",
		}}

		out, err := serializeCredentialContents(&vcc)
		require.NoError(t, err)

		terms := out["termsOfUse"].([]CredentialData)
		assert.Len(t, terms, 1)
		assert.Equal(t, CredentialData{
			"id":   "https://example.com/policies/credential/4",
			"type": "IssuerPolicy",
		}, terms[0])
	})

	t.Run("multiple entries keep their order", func(t *testing.T) {
		vcc := baseContents()
		vcc.TermsOfUse = []TermsOfUse{
			{Type: "PresentationRequiredPolicy"},
			{Type: "IssuerPolicy", ID: "https://example.com/policies/credential/4"},
		}

		out, err := serializeCredentialContents(&vcc)
		require.NoError(t, err)

		terms := out["termsOfUse"].([]CredentialData)
		assert.Len(t, terms, 2)
		assert.Equal(t, "PresentationRequiredPolicy", terms[0]["type"])
		assert.Equal(t, "IssuerPolicy", terms[1]["type"])
	})

	t.Run("missing type is rejected", func(t *testing.T) {
		vcc := baseContents()
		vcc.TermsOfUse = []TermsOfUse{
			{Type: "PresentationRequiredPolicy"},
			{ID: "https://example.com/policies/credential/4"},
		}

		_, err := serializeCredentialContents(&vcc)
		assert.EqualError(t, err, "termsOfUse[1].type is required")
	})

	t.Run("survives a JWT build and parse round trip", func(t *testing.T) {
		vcc := baseContents()
		vcc.TermsOfUse = []TermsOfUse{{Type: "PresentationRequiredPolicy"}}
		vcc.ValidFrom = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

		cred, err := NewJWTCredential(vc11(vcc), WithVerificationMethodKey("key-1"), secpVMResolver(t, "did:example:issuer"))
		require.NoError(t, err)

		contents, err := cred.GetContents()
		require.NoError(t, err)

		var payload struct {
			TermsOfUse []struct {
				Type string `json:"type"`
			} `json:"termsOfUse"`
		}
		require.NoError(t, json.Unmarshal(contents, &payload))
		assert.Len(t, payload.TermsOfUse, 1)
		assert.Equal(t, "PresentationRequiredPolicy", payload.TermsOfUse[0].Type)
	})
}

func TestSerializeCredentialContents_CredentialStatusTypeRequired(t *testing.T) {
	baseContents := func() CredentialContents {
		return CredentialContents{
			Context: []interface{}{"https://www.w3.org/ns/credentials/v2"},
			ID:      "urn:uuid:1234",
			Issuer:  "did:example:issuer",
			Types:   []string{"VerifiableCredential"},
			Subject: []Subject{{ID: "did:example:holder"}},
		}
	}

	t.Run("missing type is rejected", func(t *testing.T) {
		vcc := baseContents()
		vcc.CredentialStatus = []Status{
			{ID: "https://example.com/status/0#0", Type: "BitstringStatusListEntry"},
			{ID: "https://example.com/status/0#1", StatusPurpose: "revocation"},
		}

		_, err := serializeCredentialContents(&vcc)
		assert.EqualError(t, err, "credentialStatus[1].type is required")
	})

	t.Run("type is always written", func(t *testing.T) {
		vcc := baseContents()
		vcc.CredentialStatus = []Status{{
			ID:            "https://example.com/status/0#0",
			Type:          "BitstringStatusListEntry",
			StatusPurpose: "revocation",
		}}

		out, err := serializeCredentialContents(&vcc)
		require.NoError(t, err)

		status, ok := out["credentialStatus"].(CredentialData)
		assert.True(t, ok, "a single status collapses to an object, got %T", out["credentialStatus"])
		assert.Equal(t, "BitstringStatusListEntry", status["type"])
	})
}

// relativeIRIPattern matches an N-Quads IRI with no scheme — `<Foo>` rather than
// `<https://example.com/Foo>`. Such IRIs are not valid absolute IRIs, and JSON-LD
// processors are free to resolve them differently, which changes the canonical
// form and therefore any signature computed over it.
var relativeIRIPattern = regexp.MustCompile(`<[A-Za-z][A-Za-z0-9_-]*>`)

func TestTermsOfUse_CanonicalizationProducesAbsoluteIRIs(t *testing.T) {
	contentsWithContext := func(ctx []interface{}) map[string]interface{} {
		vcc := CredentialContents{
			Context: ctx,
			ID:      "urn:uuid:1234",
			Issuer:  "did:example:issuer",
			Types:   []string{"VerifiableCredential"},
			Subject: []Subject{{ID: "did:example:holder"}},
			TermsOfUse: []TermsOfUse{
				{Type: "PresentationRequiredPolicy"},
			},
		}

		out, err := serializeCredentialContents(&vcc)
		require.NoError(t, err)

		return normalizeCredentialData(out)
	}

	t.Run("a declared policy type canonicalizes to an absolute IRI", func(t *testing.T) {
		doc := contentsWithContext([]interface{}{
			"https://www.w3.org/ns/credentials/v2",
			map[string]interface{}{"@vocab": "https://example.com/vocab#"},
		})

		nq, err := processor.CanonicalizeDocument(doc)
		require.NoError(t, err)

		assert.Contains(t, string(nq), "<https://example.com/vocab#PresentationRequiredPolicy>")
		assert.NotRegexp(t, relativeIRIPattern, string(nq),
			"canonicalized n-quads must not contain relative IRIs")
	})

	t.Run("control: an undeclared policy type has no RDF form", func(t *testing.T) {
		// This is the trap the README warns about. Asserting it explicitly keeps
		// the invariant above meaningful: if a future context change silently
		// started declaring the term, this test would catch that the two cases
		// are no longer distinct. The legacy canonicalizer drops the relative
		// IRI; earlier json-gold releases kept it in the signed bytes.
		doc := contentsWithContext([]interface{}{
			"https://www.w3.org/ns/credentials/v2",
		})

		nq, err := processor.CanonicalizeDocument(doc)
		require.NoError(t, err)

		assert.NotContains(t, string(nq), "PresentationRequiredPolicy")
		assert.NotRegexp(t, relativeIRIPattern, string(nq))
	})
}

// mustP256VM builds a P-256 JsonWebKey2020 VM or fails the test.
func mustP256VM(t *testing.T, did, fragment string, pub *ecdsa.PublicKey) verificationmethod.VerificationMethodEntry {
	t.Helper()
	entry, err := verificationmethod.NewP256VM(did, fragment, pub)
	if err != nil {
		t.Fatalf("NewP256VM(%s, %s): %v", did, fragment, err)
	}
	return entry
}

// VCDM allows type as an array. An entry written ["BitstringStatusListEntry"]
// is a bitstring entry and must be checked, not skipped as an unknown type
// (#203 review): here it reaches the statusPurpose check.
func TestCheckRevocation_ArrayTypedEntryIsRead(t *testing.T) {
	data := CredentialData{
		"credentialStatus": map[string]interface{}{
			"type":                 []interface{}{"BitstringStatusListEntry"},
			"statusListCredential": "https://example.com/status/0",
			"statusListIndex":      "5",
		},
	}
	err := checkRevocation(data, &credentialOptions{})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "statusPurpose is required")
}

// TestCheckRevocation_StatusArray checks VC Data Model v2.0 §4.10: a
// credentialStatus set of several entries is read, and each entry is checked.
func TestCheckRevocation_StatusArray(t *testing.T) {
	bitstringEntry := func(purpose string) map[string]interface{} {
		e := map[string]interface{}{
			"type":                 "BitstringStatusListEntry",
			"statusListCredential": "https://example.com/status/0",
			"statusListIndex":      "5",
		}
		if purpose != "" {
			e["statusPurpose"] = purpose
		}
		return e
	}
	unknown := map[string]interface{}{"type": "StatusList2021Entry", "statusListIndex": "5"}

	// The second entry is refused before any fetch, so the error proves it was read.
	err := checkRevocation(CredentialData{"credentialStatus": []interface{}{unknown, bitstringEntry("")}}, &credentialOptions{})
	assert.ErrorContains(t, err, "credentialStatus[1]")
	assert.ErrorContains(t, err, "statusPurpose is required")

	// Entries of types the SDK does not read are ignored, as for a single entry.
	assert.NoError(t, checkRevocation(CredentialData{"credentialStatus": []interface{}{unknown, unknown}}, &credentialOptions{}))

	// An empty set is not "one or more objects".
	assert.ErrorContains(t, checkRevocation(CredentialData{"credentialStatus": []interface{}{}}, &credentialOptions{}), "empty array")

	// An entry that is not an object is refused.
	err = checkRevocation(CredentialData{"credentialStatus": []interface{}{unknown, "x"}}, &credentialOptions{})
	assert.ErrorContains(t, err, "credentialStatus[1] must be an object")
}
