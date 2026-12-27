package vc

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A date of VC Data Model 1.1 in a 2.0 credential is read by its name. One stated
// under an IRI whose last part is the name is refused when the dates are checked,
// and only then.
func TestVerify_DateStatedUnderAnIRI(t *testing.T) {
	sp, opts := p256TestIssuer(t, "did:example:date-issuer")
	resolver := opts[1]
	const undefined = "https://www.w3.org/ns/credentials/undefined-term#"
	for _, tc := range []struct{ member, value string }{
		{"expirationDate", "2020-01-01T00:00:00Z"},
		{"issuanceDate", "2999-01-01T00:00:00Z"},
	} {
		for _, byName := range []bool{true, false} {
			doc := map[string]interface{}{
				"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"},
				"type":     []interface{}{"VerifiableCredential"}, "issuer": "did:example:date-issuer",
				"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
			}
			if byName {
				doc["@context"] = append(doc["@context"].([]interface{}), "https://www.w3.org/ns/credentials/undefined-terms/v2")
				doc[tc.member] = tc.value
			} else {
				doc[undefined+tc.member] = tc.value
			}
			raw, err := json.Marshal(doc)
			require.NoError(t, err)
			cred, err := ParseJSONCredential(raw)
			require.NoError(t, err)
			require.NoError(t, cred.AddProofByProvider(sp, resolver))
			assert.NoError(t, cred.Verify(resolver), "%s, by name %v", tc.member, byName)

			err = cred.Verify(resolver, WithCheckExpiration())
			require.Error(t, err, "%s, by name %v", tc.member, byName)
			if byName {
				assert.NotErrorIs(t, err, ErrNotCompactedForm, tc.member)
			} else {
				assert.ErrorIs(t, err, ErrNotCompactedForm, tc.member)
				assert.ErrorContains(t, err, tc.member)
			}
		}
	}
}

// validFrom of another vocabulary is a claim of its own, not a date of the credential.
func TestVerify_ValidFromOfAnotherVocabulary(t *testing.T) {
	sp, opts := p256TestIssuer(t, "did:example:date-issuer")
	resolver := opts[1]
	cred, err := ParseJSONCredential([]byte(`{
		"@context": ["https://www.w3.org/ns/credentials/v2"], "type": ["VerifiableCredential"],
		"issuer": "did:example:date-issuer", "https://schema.org/validFrom": "2999-01-01",
		"credentialSubject": {"id": "did:example:subject"}
	}`))
	require.NoError(t, err)
	require.NoError(t, cred.AddProofByProvider(sp, resolver))
	assert.NoError(t, cred.Verify(resolver, WithCheckExpiration()))
}
