package credentialstatus

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/jose"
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

// A list may describe itself with a JSON Schema that has a property named type.
func TestVerifyAndCheckStatus_ASchemaWithAPropertyNamedType(t *testing.T) {
	priv, resolver := testKeyPair(t)
	sp, err := signer.NewP256Provider(priv)
	require.NoError(t, err)
	list := jsonmap.JSONMap(signStatusListCredential(t, priv, testIssuerDID, "revocation", buildW3CEncodedList(t, nil)))
	delete(list, "proof")
	list["@context"] = []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"}
	list["described"] = map[string]interface{}{"type": "JsonSchema", "jsonSchema": map[string]interface{}{
		"properties": map[string]interface{}{"type": map[string]interface{}{"type": "string"}}}}
	require.NoError(t, list.AddECDSAProof(sp, testVMID, "assertionMethod"))
	client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver))
	assert.NoError(t, client.VerifyAndCheckStatus(serveStatusList(t, list).URL, 5, "revocation", testIssuerDID))
}

// VC Data Model 2.0 does not define expirationDate, so the proof of a list does not
// fix its name. A list that states one is held to it, or refused.
func TestVerifyAndCheckStatus_ExpirationDateOfAList(t *testing.T) {
	const past = "2020-01-01T00:00:00Z"
	priv, resolver := testKeyPair(t)
	sp, err := signer.NewP256Provider(priv)
	require.NoError(t, err)
	check := func(contexts []interface{}, member string) error {
		list := jsonmap.JSONMap(signStatusListCredential(t, priv, testIssuerDID, "revocation", buildW3CEncodedList(t, nil)))
		delete(list, "proof")
		list["@context"], list[member] = contexts, past
		require.NoError(t, list.AddECDSAProof(sp, testVMID, "assertionMethod"))
		client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver))
		return client.VerifyAndCheckStatus(serveStatusList(t, list).URL, 5, "revocation", testIssuerDID)
	}
	const v2 = "https://www.w3.org/ns/credentials/v2"
	err = check([]interface{}{v2, "https://www.w3.org/ns/credentials/undefined-terms/v2"}, "expirationDate")
	assert.ErrorIs(t, err, ErrStatusVerification)
	assert.ErrorContains(t, err, "expired")
	err = check([]interface{}{v2}, "https://www.w3.org/ns/credentials/undefined-term#expirationDate")
	assert.ErrorIs(t, err, ErrStatusVerification)
	assert.ErrorIs(t, err, processor.ErrNotCompactedForm)
}

// The list's signer is read by exact names, and a consumer of the same JSON may
// read another case of them. The rule holds whatever key signs the list, and for
// a list issuer the verifier accepts beside the credential's.
func TestVerifyAndCheckStatus_ReadsTheListsSignerByExactNames(t *testing.T) {
	const other = "did:example:other"
	type member = map[string]interface{}
	rename := func(m member, from, to string) {
		m[to] = m[from]
		delete(m, from)
	}
	proofOf := func(list member) member { return list["proof"].(member) }

	p256, rsaPS256 := map[string]signer.SignerProvider{}, map[string]signer.SignerProvider{}
	var docs []*verificationmethod.DIDDocument
	for _, did := range []string{testIssuerDID, other} {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		p256[did], err = signer.NewP256Provider(ecKey)
		require.NoError(t, err)
		rsaPS256[did], err = signer.NewRSAProvider(rsaKey)
		require.NoError(t, err)
		vm, err := verificationmethod.NewP256VM(did, "p256", &ecKey.PublicKey)
		require.NoError(t, err)
		docs = append(docs, verificationmethod.NewDIDDocument(did, vm, verificationmethod.NewRSAVM(did, "rsa", &rsaKey.PublicKey)))
	}
	signP256 := func(doc jsonmap.JSONMap, by string) error {
		return doc.AddECDSAProof(p256[by], by+"#p256", "assertionMethod")
	}
	signRSA := func(doc jsonmap.JSONMap, by string) error {
		return doc.AddJWSProof(rsaPS256[by], by+"#rsa", "assertionMethod")
	}

	for listName, list := range map[string]struct {
		sign             func(doc jsonmap.JSONMap, by string) error
		credentialIssuer string
		badSignature     string // how the suite refuses a signature by another key
	}{
		"P-256":                          {signP256, testIssuerDID, "proof is invalid"},
		"RSA, issuer accepted by option": {signRSA, other, "PS256 signature verification failed"},
	} {
		for name, tc := range map[string]struct {
			by      string       // who signs, the list's issuer when empty
			signed  func(member) // before the list is signed
			added   func(member) // after
			variant string
			refused string // text of the refusal when no variant is the reason
			kind    error  // of that refusal, ErrStatusVerification when nil
		}{
			"exact names":              {},
			"exact names, issuer's id": {signed: func(l member) { l["issuer"] = member{"id": testIssuerDID} }},
			"signed by another DID":    {by: other, refused: `signed by "` + other + `"`},
			"another DID's proof under the issuer's name": {by: other, added: func(l member) {
				id := proofOf(l)["verificationMethod"].(string)
				proofOf(l)["verificationMethod"] = testIssuerDID + strings.TrimPrefix(id, other)
			}, refused: list.badSignature},
			"another DID's proof beside the issuer's": {signed: func(l member) {
				require.NoError(t, list.sign(l, testIssuerDID))
			}, by: other, refused: `proof 1 signed by "` + other + `"`},
			"no issuer":           {signed: func(l member) { delete(l, "issuer") }, refused: "has no issuer", kind: ErrMalformedValue},
			"no id in the issuer": {signed: func(l member) { l["issuer"] = member{"name": "x"} }, refused: "has no issuer", kind: ErrMalformedValue},
			"no proof":            {added: func(l member) { delete(l, "proof") }, refused: "has no proof"},

			"Issuer beside issuer":  {signed: func(l member) { l["Issuer"] = other }, variant: "Issuer"},
			"Issuer alone":          {signed: func(l member) { rename(l, "issuer", "Issuer") }, variant: "Issuer"},
			"ID beside issuer's id": {signed: func(l member) { l["issuer"] = member{"id": testIssuerDID, "ID": other} }, variant: "ID"},
			"ID alone":              {signed: func(l member) { l["issuer"] = member{"ID": testIssuerDID} }, variant: "ID"},
			"Proof beside proof":    {added: func(l member) { l["Proof"] = l["proof"] }, variant: "Proof"},
			"Proof alone":           {added: func(l member) { rename(l, "proof", "Proof") }, variant: "Proof"},
			"VerificationMethod beside verificationMethod": {added: func(l member) {
				proofOf(l)["VerificationMethod"] = other + "#p256"
			}, variant: "VerificationMethod"},
			"VerificationMethod alone": {added: func(l member) {
				rename(proofOf(l), "verificationMethod", "VerificationMethod")
			}, variant: "VerificationMethod"},
			"VerificationMethod alone, in the second proof": {added: func(l member) {
				second := maps.Clone(proofOf(l))
				rename(second, "verificationMethod", "VerificationMethod")
				l["proof"] = []interface{}{l["proof"], second}
			}, variant: "VerificationMethod"},
		} {
			t.Run(listName+"/"+name, func(t *testing.T) {
				priv, _ := testKeyPair(t)
				doc := jsonmap.JSONMap(signStatusListCredential(t, priv, testIssuerDID, "revocation", buildW3CEncodedList(t, nil)))
				delete(doc, "proof")
				doc["@context"] = []interface{}{
					"https://www.w3.org/ns/credentials/v2",
					"https://w3id.org/security/suites/jws-2020/v1",
					"https://www.w3.org/ns/credentials/undefined-terms/v2",
				}
				if tc.signed != nil {
					tc.signed(doc)
				}
				by := testIssuerDID
				if tc.by != "" {
					by = tc.by
				}
				require.NoError(t, list.sign(doc, by))
				raw, err := json.Marshal(doc)
				require.NoError(t, err)
				var served member
				require.NoError(t, json.Unmarshal(raw, &served))
				if tc.added != nil {
					tc.added(served)
				}

				client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(verificationmethod.NewStaticResolver(docs...)),
					WithAcceptedListIssuers(other, testIssuerDID, other))
				err = client.VerifyAndCheckStatus(serveStatusList(t, served).URL, 5, "revocation", list.credentialIssuer)
				switch {
				case tc.variant != "":
					requireVariantRefused(t, err, tc.variant)
				case tc.refused != "":
					require.ErrorContains(t, err, tc.refused)
					kind := tc.kind
					if kind == nil {
						kind = ErrStatusVerification
					}
					require.ErrorIs(t, err, kind)
				default:
					require.NoError(t, err)
				}
			})
		}
	}

	t.Run("JwtProof2020/Jwt alone", func(t *testing.T) {
		list, resolver := jwtProofStatusList(t, time.Now().Add(time.Hour), nil)
		rename(proofOf(list), "jwt", "Jwt")
		client := NewClient(WithHTTPClient(testHTTPClient()), WithResolver(resolver), WithLegacyStatusList())
		err := client.VerifyAndCheckStatus(serveStatusList(t, list).URL, 5, "revocation", testIssuerDID)
		requireVariantRefused(t, err, "Jwt")
	})
}

func requireVariantRefused(t *testing.T, err error, variant string) {
	t.Helper()
	require.ErrorIs(t, err, jose.ErrMalformed)
	require.ErrorIs(t, err, ErrStatusVerification)
	require.ErrorContains(t, err, `"`+variant+`"`)
}
