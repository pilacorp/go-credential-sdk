package vc

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/piprate/json-gold/ld"
	"github.com/stretchr/testify/require"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// testdata/legacy_hash.json holds, for each credential, the Hash() of the
// released v1.15.1 module ("" when it returned an error) and the Hash() of
// this version. The proofs are not signatures: Hash does not read one.
func TestLegacyHash_IsTheHashOfV1_15_1(t *testing.T) {
	raw, err := os.ReadFile("testdata/legacy_hash.json")
	require.NoError(t, err)
	var cases []struct {
		Name       string          `json:"name"`
		Released   string          `json:"v1.15.1"`
		Current    string          `json:"current"`
		Credential json.RawMessage `json:"credential"`
	}
	require.NoError(t, json.Unmarshal(raw, &cases))
	require.NotEmpty(t, cases)

	requireHash := func(t *testing.T, want, got string, err error) {
		t.Helper()
		if want == "" {
			require.Error(t, err)
			return
		}
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			c, err := ParseCredential(tc.Credential)
			require.NoError(t, err)

			got, err := LegacyHash(c)
			requireHash(t, tc.Released, got, err)

			got, err = LegacyHash(&ECDSASDCredential{base: c.(*JSONCredential)})
			requireHash(t, tc.Released, got, err)

			// A change here renames every record stored under Hash: README
			// must list it, and LegacyHash does not cover it.
			got, err = c.Hash()
			requireHash(t, tc.Current, got, err)
		})
	}
}

func TestLegacyHash_TokenIsHash(t *testing.T) {
	const token = "eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJKV1QifQ." +
		"eyJpc3MiOiJkaWQ6ZXhhbXBsZTppc3N1ZXIiLCJ2YyI6eyJAY29udGV4dCI6WyJodHRwczovL3d3dy53My5vcmcvMjAxOC9jcmVkZW50aWFscy92MSJdLCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIl0sImlzc3VlciI6ImRpZDpleGFtcGxlOmlzc3VlciIsImNyZWRlbnRpYWxTdWJqZWN0Ijp7ImlkIjoiZGlkOmV4YW1wbGU6aG9sZGVyIn19fQ." +
		"AAAA"
	c, err := ParseCredential([]byte(token))
	require.NoError(t, err)
	got, err := LegacyHash(c)
	require.NoError(t, err)
	require.Equal(t, "3f4f883d6b827910cc69f81e30fe2e5f1f742c1337dad0808e07af42a0a43899", got)
}

func TestLegacyHash_RefusesWhatHasNoHash(t *testing.T) {
	_, err := LegacyHash(nil)
	require.ErrorContains(t, err, "credential is nil")

	unsigned, err := ParseCredential([]byte(`{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"issuer":"did:example:issuer","credentialSubject":{"id":"did:example:holder"}}`))
	require.NoError(t, err)
	_, err = LegacyHash(unsigned)
	require.ErrorContains(t, err, "must have proof")
}

const hexSignedCredential = `{"@context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiableCredential"],"issuer":"did:example:issuer","credentialSubject":{"id":"did:example:holder"},"proof":{"type":"DataIntegrityProof","proofValue":"00"}}`

// The Hash of a wrapper is the new value, so returning it would look like a
// record that does not exist.
func TestLegacyHash_RefusesAWrappedCredential(t *testing.T) {
	c, err := ParseCredential([]byte(hexSignedCredential))
	require.NoError(t, err)
	_, err = LegacyHash(struct{ Credential }{c})
	require.ErrorContains(t, err, "is not a credential type of this SDK")
}

// The error can repeat the sender's context, so its text and the Details of the
// JSON-LD error in it are one bounded line.
func TestLegacyHash_BoundsTheError(t *testing.T) {
	for name, v := range map[string]string{"long": strings.Repeat("a", 200_000), "line breaks": strings.Repeat("\n", 20_000)} {
		c, err := ParseCredential([]byte(hexSignedCredential))
		require.NoError(t, err)
		c.(*JSONCredential).credentialData["@context"] = map[string]interface{}{"t": []interface{}{v}}
		_, err = LegacyHash(c)
		var found *ld.JsonLdError
		require.ErrorAs(t, err, &found, name)
		require.Equal(t, ld.InvalidTermDefinition, found.Code, name)
		for _, text := range []string{err.Error(), found.Error()} {
			require.LessOrEqual(t, len(text), 1024, name)
			require.NotContains(t, text, "\n", name)
		}
	}
}

func TestLegacyHash_StopsAtMaxValues(t *testing.T) {
	c, err := ParseCredential([]byte(hexSignedCredential))
	require.NoError(t, err)
	// 5 members, 1 context, 1 type, 1 subject member and 2 proof members.
	_, err = LegacyHash(c, processor.JSONLDLimits{MaxValues: 10})
	require.NoError(t, err)
	for _, c := range []Credential{c, &ECDSASDCredential{base: c.(*JSONCredential)}} {
		_, err = LegacyHash(c, processor.JSONLDLimits{MaxValues: 9})
		require.ErrorIs(t, err, processor.ErrTooManyValues)
	}
}
