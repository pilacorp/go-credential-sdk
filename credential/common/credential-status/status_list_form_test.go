package credentialstatus

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// The proof signs the RDF of the list and the client reads the list by name.
// Whoever serves the list can write its JSON another way without touching the
// RDF, so that a name is read as something nobody signed; the proof still
// verifies, so the names have to be held to it (VC Data Integrity 1.0 §4.6).
func TestVerifyAndCheckStatus_RefusesAListWhoseNamesAreNotWhatIsSigned(t *testing.T) {
	const (
		status = "https://www.w3.org/ns/credentials/status#"
		cred   = "https://www.w3.org/2018/credentials#"
		sec    = "https://w3id.org/security#"
		xsd    = "http://www.w3.org/2001/XMLSchema#"
	)
	term := func(id, typ string) map[string]interface{} { return map[string]interface{}{"@id": id, "@type": typ} }
	// The terms of the list with the IRIs credentials/v2 gives them, so the RDF
	// stays, but for encodedList: "signed" has its IRI, and encodedList is an
	// alias of @index, which RDF does not carry.
	contexts := []interface{}{"https://www.w3.org/2018/credentials/v1", map[string]interface{}{
		"BitstringStatusListCredential": status + "BitstringStatusListCredential",
		"BitstringStatusList":           status + "BitstringStatusList",
		"statusPurpose":                 status + "statusPurpose",
		"signed":                        term(status+"encodedList", sec+"multibase"),
		"encodedList":                   "@index",
		"validFrom":                     term(cred+"validFrom", xsd+"dateTime"),
		"validUntil":                    term(cred+"validUntil", xsd+"dateTime"),
		"DataIntegrityProof":            sec + "DataIntegrityProof",
		"cryptosuite":                   term(sec+"cryptosuite", sec+"cryptosuiteString"),
		"created":                       term("http://purl.org/dc/terms/created", xsd+"dateTime"),
		"verificationMethod":            term(sec+"verificationMethod", "@id"),
		"proofPurpose":                  term(sec+"proofPurpose", "@vocab"),
		"assertionMethod":               sec + "assertionMethod",
	}}

	priv, resolver := testKeyPair(t)
	check := func(t *testing.T, list map[string]interface{}, opts ...Option) error {
		t.Helper()
		server := serveStatusList(t, list)
		client := NewClient(append([]Option{WithHTTPClient(testHTTPClient()), WithResolver(resolver)}, opts...)...)
		return client.VerifyAndCheckStatus(server.URL, 5, "revocation", testIssuerDID)
	}
	signed := func(t *testing.T, revoked ...int) map[string]interface{} {
		t.Helper()
		raw, err := json.Marshal(signStatusListCredential(t, priv, testIssuerDID, "revocation", buildW3CEncodedList(t, revoked)))
		require.NoError(t, err)
		var list map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &list))
		return list
	}
	require.NoError(t, check(t, signed(t)), "the list as signed")
	require.ErrorContains(t, check(t, signed(t, 5)), "credential status is set")

	for name, tc := range map[string]struct {
		rewrite func(list map[string]interface{})
		want    error
	}{
		// A list may name only contexts the SDK bundles, so a context that
		// renames encodedList is refused before any name is read.
		"encodedList is an alias of @index": {func(list map[string]interface{}) {
			list["@context"] = contexts
			subject := list["credentialSubject"].(map[string]interface{})
			subject["signed"], subject["encodedList"] = subject["encodedList"], buildW3CEncodedList(t, nil)
		}, processor.ErrUnknownContext},
		"validUntil under @nest": {func(list map[string]interface{}) {
			list["@nest"] = map[string]interface{}{"validUntil": list["validUntil"]}
			delete(list, "validUntil")
		}, processor.ErrNotCompactedForm},
	} {
		t.Run(name, func(t *testing.T) {
			list := signed(t)
			tc.rewrite(list)
			err := check(t, list)
			assert.ErrorIs(t, err, tc.want)
			assert.ErrorIs(t, err, ErrStatusVerification)
		})
	}
	// A verifier that approves the rewritten context gets past the context
	// validation, and the compacted form check still refuses the alias.
	t.Run("encodedList alias under an approved context", func(t *testing.T) {
		list := signed(t)
		list["@context"] = contexts
		subject := list["credentialSubject"].(map[string]interface{})
		subject["signed"], subject["encodedList"] = subject["encodedList"], buildW3CEncodedList(t, nil)
		err := check(t, list, WithKnownContexts(contexts))
		assert.ErrorIs(t, err, processor.ErrNotCompactedForm)
		assert.NotErrorIs(t, err, processor.ErrUnknownContext)
	})
}
