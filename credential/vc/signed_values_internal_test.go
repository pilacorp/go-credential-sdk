package vc

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	credentialstatus "github.com/pilacorp/go-credential-sdk/credential/common/credential-status"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
)

const (
	quadCredentials = "<https://www.w3.org/2018/credentials#"
	quadStatus      = "<https://www.w3.org/ns/credentials/status#"
)

// signedCredential reads a credential <urn:c> from the statements a proof signs.
func signedCredential(t *testing.T, more ...string) afterProof {
	form := []string{"<urn:c> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> " + quadCredentials + "VerifiableCredential> .\n"}
	for _, quad := range more {
		form = append(form, quad+" .\n")
	}
	signed, err := diproof.SignedDocument(form, "VerifiableCredential", nil, false)
	require.NoError(t, err)
	return afterProof{signed: signed}
}

// The form check refuses most credentials whose JSON does not say these values, so
// the checks that read the statements are given them here directly.
func TestCheckAfterProof_SignedValues(t *testing.T) {
	doc := CredentialData{"@context": []interface{}{"https://www.w3.org/ns/credentials/v2"}, "type": "VerifiableCredential", "credentialSubject": map[string]interface{}{"id": "did:example:s"}, "issuer": "did:example:a", "credentialSchema": map[string]interface{}{"id": "https://schema.example/1", "type": "JsonSchema"},
		"credentialStatus": map[string]interface{}{"type": "BitstringStatusListEntry", "statusPurpose": "refresh", "statusListCredential": "https://status.example/1", "statusListIndex": "5"}}
	load := func(string) ([]byte, error) { return []byte(`{}`), nil }
	for name, c := range map[string]struct {
		options credentialOptions
		quads   []string
		want    string
	}{
		"dates": {credentialOptions{isCheckExpiration: true},
			[]string{"<urn:c> " + quadCredentials + `validUntil> "2020-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime>`}, "credential is expired"},
		"one more schema": {credentialOptions{isValidateSchema: true, loadedSchemaLoader: load},
			[]string{"<urn:c> " + quadCredentials + "credentialSchema> <https://schema.example/1>", "<urn:c> " + quadCredentials + "credentialSchema> <https://schema.example/2>"}, "signs 2 schemas"},
		"another issuer of the status": {credentialOptions{isCheckRevocation: true, isVerifyProof: true},
			[]string{"<urn:c> " + quadCredentials + "issuer> <did:example:b>", "<urn:c> " + quadCredentials + "credentialStatus> <urn:s>",
				"<urn:s> " + quadStatus + `statusPurpose> "revocation"`, "<urn:s> " + quadStatus + "statusListCredential> <https://status.example/1>", "<urn:s> " + quadStatus + `statusListIndex> "5"`}, "issuer is not the one the proof signs"},
	} {
		t.Run(name, func(t *testing.T) {
			assert.ErrorContains(t, checkAfterProof(doc, &c.options, signedCredential(t, c.quads...)), c.want)
		})
	}
}

func TestAddSignedEntries(t *testing.T) {
	const list = "https://status.example/1"
	entry := func(more ...string) []string {
		quads := []string{"<urn:c> " + quadCredentials + "credentialStatus> <urn:s>"}
		for _, m := range more {
			name, value, _ := strings.Cut(m, " ")
			quads = append(quads, "<urn:s> "+quadStatus+name+"> "+value)
		}
		return quads
	}
	read, err := readStatusEntries([]interface{}{map[string]interface{}{"type": "BitstringStatusListEntry", "statusPurpose": "suspension",
		"statusListCredential": list, "statusListIndex": "5"}}, afterProof{})
	require.NoError(t, err)

	same, err := addSignedEntries(read, signedCredential(t, entry(`statusPurpose "suspension"`, "statusListCredential <"+list+">", `statusListIndex "5"`)...).signed)
	require.NoError(t, err)
	assert.Len(t, same, 1, "a bit the JSON gives is read once")

	more, err := addSignedEntries(read, signedCredential(t, entry(`statusPurpose "refresh"`, `statusPurpose "revocation"`, `statusPurpose "suspension"`, `statusPurpose "x"`,
		"statusListCredential <"+list+">", `statusListIndex "6"`)...).signed)
	require.NoError(t, err)
	require.Len(t, more, 2)
	assert.Equal(t, "suspension", more[1].entry.Purpose, "read for the purpose the JSON gives")
	assert.Equal(t, 6, more[1].position)

	more, err = addSignedEntries(nil, signedCredential(t, entry(`statusPurpose "revocation"`, `statusPurpose "refresh"`, "statusListCredential <"+list+">", `statusListIndex "5"`)...).signed)
	require.NoError(t, err)
	assert.Len(t, more, 1, "a purpose that leaves the credential valid hides no other")

	more, err = addSignedEntries(read, signedCredential(t, entry(`statusPurpose "suspension"`, "statusListCredential <"+list+">", "statusListCredential <"+list+"/2>",
		`statusListIndex "0006"`, `statusSize "1"`)...).signed)
	require.NoError(t, err)
	require.Len(t, more, 3)
	assert.Equal(t, []int{6, 6}, []int{more[1].position, more[2].position})
	assert.ElementsMatch(t, []string{list, list + "/2"}, []string{more[1].entry.ListURL, more[2].entry.ListURL})

	more, err = addSignedEntries(read, signedCredential(t, entry(`statusPurpose "suspension"`, `statusListCredential "no URL"`)...).signed)
	require.NoError(t, err)
	assert.Len(t, more, 1, "an entry with no index names no bit")

	_, err = addSignedEntries(read, signedCredential(t, entry(`statusPurpose "suspension"`, "statusListCredential <"+list+">", `statusListIndex "6"`, `statusListIndex "-1"`)...).signed)
	assert.ErrorContains(t, err, "as the proof signs it")

	_, err = addSignedEntries(read, signedCredential(t, entry(`statusPurpose "suspension"`, "statusListCredential <"+list+">", `statusListIndex "-1"`)...).signed)
	assert.ErrorContains(t, err, "as the proof signs it")

	_, err = addSignedEntries(read, signedCredential(t, entry(`statusPurpose "suspension"`, "statusListCredential <"+list+">", `statusListIndex "6"`,
		`statusSize "2"^^<https://www.w3.org/2001/XMLSchema#integer>`)...).signed)
	assert.ErrorIs(t, err, credentialstatus.ErrUnsupported)
	assert.ErrorContains(t, err, `statusPurpose "suspension" and statusSize "2"`)
}

// Which value belongs to which is not stated once two of the three have several.
func TestAddSignedEntries_ValuesThatBelongTogether(t *testing.T) {
	const purpose, list, index = quadStatus + "statusPurpose> ", quadStatus + "statusListCredential> ", quadStatus + "statusListIndex> "
	for _, c := range []struct {
		purposes, lists, indexes int
		refused                  bool
	}{
		{1, 1, 1, false}, {2, 1, 1, false}, {1, 2, 1, false}, {1, 1, 2, false},
		{2, 2, 1, true}, {2, 1, 2, true}, {1, 2, 2, true}, {2, 2, 2, true},
	} {
		quads := []string{"<urn:c> " + quadCredentials + "credentialStatus> <urn:s>"}
		quads = append(quads, []string{"<urn:s> " + purpose + `"revocation"`, "<urn:s> " + purpose + `"suspension"`}[:c.purposes]...)
		quads = append(quads, []string{"<urn:s> " + list + "<https://status.example/1>", "<urn:s> " + list + "<https://status.example/2>"}[:c.lists]...)
		quads = append(quads, []string{"<urn:s> " + index + `"5"`, "<urn:s> " + index + `"6"`}[:c.indexes]...)
		_, err := addSignedEntries(nil, signedCredential(t, quads...).signed)
		if !c.refused {
			assert.NoError(t, err, "%+v", c)
			continue
		}
		assert.ErrorIs(t, err, ErrNotCompactedForm, "%+v", c)
		assert.ErrorContains(t, err, `entry "urn:s"`, "%+v", c)
	}
}
