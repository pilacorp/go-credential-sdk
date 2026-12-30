package vc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	credentialstatus "github.com/pilacorp/go-credential-sdk/credential/common/credential-status"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/common/util"
)

// statusListContextURL is the context of StatusList2021, which the SDK does not
// bundle; the test serves its terms.
const statusListContextURL = "https://w3id.org/vc/status-list/2021/v1"

// serveOldLists serves signed lists in the form v1.15.1 read: wrapped in data, no
// multibase prefix, least significant bit first, bit 5 set. The path says what the list
// is: /<statusPurpose>, or /<statusPurpose>/2021 for the types of StatusList2021.
func serveOldLists(t *testing.T, sp signer.SignerProvider) string {
	t.Helper()
	bits := make([]byte, 16384)
	bits[0] = 1 << 5
	encoded, err := util.CompressToBase64URL(bits)
	require.NoError(t, err)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		purpose, form, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		listType, subjectType := "BitstringStatusListCredential", "BitstringStatusList"
		if form == "2021" {
			listType, subjectType = "StatusList2021Credential", "StatusList2021"
		}
		list := jsonmap.JSONMap{
			"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"},
			"type":              []interface{}{"VerifiableCredential", listType},
			"issuer":            entriesIssuer,
			"credentialSubject": map[string]interface{}{"type": subjectType, "statusPurpose": purpose, "encodedList": encoded},
		}
		if err := list.AddECDSAProof(sp, entriesIssuer+"#key-1", "assertionMethod"); err != nil {
			t.Errorf("sign list: %v", err)
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": map[string]interface{}(list)})
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// TestCheckRevocation_EntryKinds runs what a status entry can say, by type and
// purpose, over lists that v1.15.1 read. Where v1.15.1 answered "credential is
// revoked", two rows pass: an unknown type in vc+jwt, which VC-JOSE-COSE §5.4
// decides, and a message entry over a list for revocation.
func TestCheckRevocation_EntryKinds(t *testing.T) {
	sp, opts := p256TestIssuer(t, entriesIssuer)
	lists := serveOldLists(t, sp)
	check := func(form afterProof, entry map[string]interface{}, more ...CredentialOpt) error {
		more = append(more, opts[1], WithStatusListHTTPClient(&http.Client{Timeout: 10 * time.Second}))
		return checkRevocation(CredentialData{"issuer": entriesIssuer, "credentialStatus": entry}, getOptions(more...), form)
	}
	entry := func(typ interface{}, purpose, index, list string) map[string]interface{} {
		e := map[string]interface{}{"statusListIndex": index, "statusListCredential": lists + list}
		if typ != nil {
			e["type"] = typ
		}
		if purpose != "" {
			e["statusPurpose"] = purpose
		}
		return e
	}

	const bitstring, list2021, other = "BitstringStatusListEntry", "StatusList2021Entry", "ExampleStatusEntry"
	for _, tc := range []struct {
		name  string
		entry func(index string) map[string]interface{}
		jose  bool
		// set and clear are the errors for bit 5 and bit 6; nil passes.
		set, clear error
	}{
		{name: "bitstring revocation", entry: func(i string) map[string]interface{} { return entry(bitstring, "revocation", i, "/revocation") }, set: credentialstatus.ErrStatusSet},
		{name: "2021 revocation", entry: func(i string) map[string]interface{} { return entry(list2021, "revocation", i, "/revocation") }, set: credentialstatus.ErrStatusSet},
		{name: "2021 revocation, vc+jwt", jose: true, entry: func(i string) map[string]interface{} { return entry(list2021, "revocation", i, "/revocation") }, set: credentialstatus.ErrStatusSet},
		{name: "2021 among types", entry: func(i string) map[string]interface{} {
			return entry([]interface{}{other, list2021}, "revocation", i, "/revocation")
		}, set: credentialstatus.ErrStatusSet},
		{name: "2021 suspension", entry: func(i string) map[string]interface{} { return entry(list2021, "suspension", i, "/suspension") }, set: credentialstatus.ErrStatusSet},
		{name: "2021 list types", entry: func(i string) map[string]interface{} { return entry(list2021, "revocation", i, "/revocation/2021") }, set: credentialstatus.ErrMalformedValue, clear: credentialstatus.ErrMalformedValue},
		{name: "2021 as an IRI, vc+jwt", jose: true, entry: func(i string) map[string]interface{} {
			return entry("https://w3id.org/vc/status-list#StatusList2021Entry", "revocation", i, "/revocation")
		}, set: credentialstatus.ErrStatusSet},
		{name: "bitstring as an IRI, vc+jwt", jose: true, entry: func(i string) map[string]interface{} {
			return entry("https://www.w3.org/ns/credentials/status#BitstringStatusListEntry", "revocation", i, "/revocation")
		}, set: credentialstatus.ErrStatusSet},
		{name: "2021 without a purpose", entry: func(i string) map[string]interface{} { return entry(list2021, "", i, "/revocation") }, set: credentialstatus.ErrMalformedValue, clear: credentialstatus.ErrMalformedValue},
		{name: "2021 over a list for another purpose", entry: func(i string) map[string]interface{} { return entry(list2021, "suspension", i, "/revocation") }, set: credentialstatus.ErrStatusVerification, clear: credentialstatus.ErrStatusVerification},

		{name: "bitstring message", entry: func(i string) map[string]interface{} { return entry(bitstring, "message", i, "/message") }},
		{name: "bitstring refresh", entry: func(i string) map[string]interface{} { return entry(bitstring, "refresh", i, "/refresh") }},
		{name: "2021 message", entry: func(i string) map[string]interface{} { return entry(list2021, "message", i, "/message") }},
		{name: "message over a revocation list", entry: func(i string) map[string]interface{} { return entry(bitstring, "message", i, "/revocation") }},
		{name: "message with two bits", entry: func(i string) map[string]interface{} {
			e := entry(bitstring, "message", i, "/message")
			e["statusSize"] = 2
			e["statusMessage"] = []interface{}{
				map[string]interface{}{"status": "0x0", "message": "a"}, map[string]interface{}{"status": "0x1", "message": "b"},
				map[string]interface{}{"status": "0x2", "message": "c"}, map[string]interface{}{"status": "0x3", "message": "d"},
			}
			return e
		}},
		{name: "message without a list", entry: func(i string) map[string]interface{} {
			return map[string]interface{}{"type": bitstring, "statusPurpose": "message", "statusListIndex": i}
		}, set: credentialstatus.ErrMalformedValue, clear: credentialstatus.ErrMalformedValue},
		{name: "a purpose of the issuer's own", entry: func(i string) map[string]interface{} { return entry(bitstring, "withdrawn", i, "/withdrawn") }, set: credentialstatus.ErrUnsupported, clear: credentialstatus.ErrUnsupported},

		{name: "unknown type into a list", entry: func(i string) map[string]interface{} { return entry(other, "revocation", i, "/revocation") }, set: credentialstatus.ErrStatusSet},
		{name: "no type", entry: func(i string) map[string]interface{} { return entry(nil, "revocation", i, "/revocation") }, set: credentialstatus.ErrStatusSet},
		{name: "no type, vc+jwt", jose: true, entry: func(i string) map[string]interface{} { return entry(nil, "revocation", i, "/revocation") }, set: credentialstatus.ErrStatusSet},
		{name: "unknown type into a list, vc+jwt", jose: true, entry: func(i string) map[string]interface{} { return entry(other, "revocation", i, "/revocation") }},
		{name: "unknown type with an index only", entry: func(i string) map[string]interface{} {
			return map[string]interface{}{"type": other, "statusPurpose": "revocation", "statusListIndex": i}
		}, set: credentialstatus.ErrMalformedValue, clear: credentialstatus.ErrMalformedValue},
		{name: "unknown type with a list only", entry: func(string) map[string]interface{} {
			return map[string]interface{}{"type": other, "statusPurpose": "revocation", "statusListCredential": lists + "/revocation"}
		}, set: credentialstatus.ErrMalformedValue, clear: credentialstatus.ErrMalformedValue},
		{name: "another mechanism", entry: func(i string) map[string]interface{} {
			return map[string]interface{}{"type": "RevocationList2020Status", "revocationListIndex": i, "revocationListCredential": lists + "/revocation"}
		}, set: credentialstatus.ErrMalformedValue, clear: credentialstatus.ErrMalformedValue},
		{name: "empty object", entry: func(string) map[string]interface{} { return map[string]interface{}{} }},
		{name: "another mechanism, vc+jwt", jose: true, entry: func(i string) map[string]interface{} {
			return map[string]interface{}{"type": "RevocationList2020Status", "revocationListIndex": i, "revocationListCredential": lists + "/revocation"}
		}},
	} {
		for index, want := range map[string]error{"5": tc.set, "6": tc.clear} {
			err := check(afterProof{jose: tc.jose}, tc.entry(index), WithLegacyStatusList())
			if want == nil {
				assert.NoError(t, err, "%s, index %s", tc.name, index)
				continue
			}
			assert.ErrorIs(t, err, want, "%s, index %s", tc.name, index)
		}
	}

	// Without the option an old list is refused, and the error names the option.
	err := check(afterProof{}, entry(list2021, "revocation", "6", "/revocation"))
	assert.ErrorIs(t, err, credentialstatus.ErrMalformedValue)
	assert.ErrorContains(t, err, "WithLegacyStatusList")
}

// TestVerify_StatusTypeByForm checks through Verify which forms VC-JOSE-COSE
// §5.4 reaches: they ignore a status type nobody knows, the others read its list,
// and all of them read StatusList2021Entry.
func TestVerify_StatusTypeByForm(t *testing.T) {
	sp, opts := p256TestIssuer(t, entriesIssuer)
	resolver := opts[1]
	lists := serveOldLists(t, sp)
	type credential interface {
		Credential
		AddProofByProvider(signer.SignerProvider, ...CredentialOpt) error
	}
	for form, tc := range map[string]struct {
		build          func(CredentialContents) (credential, error)
		ignoresUnknown bool
	}{
		"JSON-LD":    {build: func(c CredentialContents) (credential, error) { return NewJSONCredential(c) }},
		"VC 1.1 JWT": {build: func(c CredentialContents) (credential, error) { return NewJWTCredential(vc11(c), resolver) }},
		"vc+jwt":     {build: func(c CredentialContents) (credential, error) { return NewJOSECredential(c, resolver) }, ignoresUnknown: true},
		"vc+cose":    {build: func(c CredentialContents) (credential, error) { return NewCOSECredential(c, resolver) }, ignoresUnknown: true},
	} {
		verify := func(statusType string) error {
			cred, err := tc.build(CredentialContents{
				Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"},
				ID:        "urn:uuid:8c4e2a10-5a0f-4d0e-9a55-6f1f0d7c2b31",
				Types:     []string{"VerifiableCredential"},
				Issuer:    entriesIssuer,
				ValidFrom: time.Now().Add(-time.Hour),
				Subject:   []Subject{{ID: "did:example:subject"}},
				CredentialStatus: []Status{{
					ID: "https://status.example/1#5", Type: statusType, StatusPurpose: "revocation",
					StatusListIndex: "5", StatusListCredential: lists + "/revocation",
				}},
			})
			require.NoError(t, err, form)
			require.NoError(t, cred.AddProofByProvider(sp, resolver), form)
			return cred.Verify(resolver, WithCheckRevocation(), WithLegacyStatusList(), WithStatusListHTTPClient(&http.Client{Timeout: 10 * time.Second}))
		}
		assert.ErrorIs(t, verify("StatusList2021Entry"), credentialstatus.ErrStatusSet, form)
		if err := verify("ExampleStatusEntry"); tc.ignoresUnknown {
			assert.NoError(t, err, form)
		} else {
			assert.ErrorIs(t, err, credentialstatus.ErrStatusSet, form)
		}
	}
}

// An entry whose type and members come as IRIs is refused, not skipped as one of
// another type, whatever IRIs the context gives.
func TestVerify_StatusEntryAsIRIs(t *testing.T) {
	sp, opts := p256TestIssuer(t, entriesIssuer)
	resolver := opts[1]
	for name, iri := range map[string]struct{ typ, purpose, index, list string }{
		"the vocabulary of StatusList2021": {
			"https://w3id.org/vc/status-list#StatusList2021Entry", "https://w3id.org/vc/status-list#statusPurpose",
			"https://w3id.org/vc/status-list#statusListIndex", "https://w3id.org/vc/status-list#statusListCredential",
		},
		"a vocabulary of the issuer": {
			"https://issuer.example/v#Entry", "https://issuer.example/v#why",
			"https://issuer.example/v#position", "https://issuer.example/v#list",
		},
	} {
		contextLoader := WithContextLoader(func(_ context.Context, url string) ([]byte, error) {
			if url != statusListContextURL {
				return nil, fmt.Errorf("unexpected context %q", url)
			}
			return json.Marshal(map[string]interface{}{"@context": map[string]interface{}{
				"@protected": true,
				"StatusList2021Entry": map[string]interface{}{"@id": iri.typ, "@context": map[string]interface{}{
					"@protected": true, "id": "@id", "type": "@type",
					"statusPurpose": iri.purpose, "statusListIndex": iri.index,
					"statusListCredential": map[string]interface{}{"@id": iri.list, "@type": "@id"},
				}},
			}})
		})
		document := func(contexts []interface{}, entry map[string]interface{}) map[string]interface{} {
			return map[string]interface{}{
				"@context": contexts, "type": []interface{}{"VerifiableCredential"}, "issuer": entriesIssuer,
				"credentialSubject": map[string]interface{}{"id": "did:example:subject"}, "credentialStatus": entry,
			}
		}
		raw, err := json.Marshal(document([]interface{}{"https://www.w3.org/ns/credentials/v2", statusListContextURL}, map[string]interface{}{
			"id": "https://status.example/1#5", "type": "StatusList2021Entry", "statusPurpose": "revocation",
			"statusListIndex": "5", "statusListCredential": "https://status.example/1",
		}))
		require.NoError(t, err)
		cred, err := ParseJSONCredential(raw, contextLoader)
		require.NoError(t, err, name)
		require.NoError(t, cred.AddProofByProvider(sp, resolver, contextLoader), name)
		serialized, err := cred.Serialize()
		require.NoError(t, err)

		asIRIs := document([]interface{}{"https://www.w3.org/ns/credentials/v2"}, map[string]interface{}{
			"id": "https://status.example/1#5", "type": iri.typ, iri.purpose: "revocation",
			iri.index: "5", iri.list: map[string]interface{}{"id": "https://status.example/1"},
		})
		asIRIs["proof"] = serialized.(map[string]interface{})["proof"]
		raw, err = json.Marshal(asIRIs)
		require.NoError(t, err)
		cred, err = ParseJSONCredential(raw)
		require.NoError(t, err, name)
		require.NoError(t, cred.Verify(resolver), "%s: the proof verifies", name)

		fetched := errors.New("the list was fetched")
		noFetch := WithStatusListHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, fetched })})
		err = cred.Verify(resolver, WithCheckRevocation(), noFetch)
		assert.ErrorIs(t, err, credentialstatus.ErrMalformedValue, name)
		assert.ErrorContains(t, err, iri.typ, name)
		assert.NotErrorIs(t, err, fetched, name)
	}
}

// The size of an entry is read from the entry. A credential that states it
// elsewhere is refused when the status is checked, before a list is fetched, and
// only then. Signing refuses a size of 2 stated for the entry, and signs one of 1.
func TestVerify_StatusSizeStatedOutsideTheEntry(t *testing.T) {
	sp, opts := p256TestIssuer(t, entriesIssuer)
	resolver := opts[1]
	const id = "https://status.example/1#5"
	raw, err := json.Marshal(map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"},
		"type":     []interface{}{"VerifiableCredential"}, "issuer": entriesIssuer,
		"credentialSubject": map[string]interface{}{"id": "did:example:subject", "about": map[string]interface{}{"id": id, "type": "BitstringStatusListEntry", "statusSize": 1}},
		"credentialStatus": map[string]interface{}{
			"id": id, "type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "5", "statusListCredential": "https://status.example/1",
		},
	})
	require.NoError(t, err)
	cred, err := ParseJSONCredential(raw)
	require.NoError(t, err)
	require.NoError(t, cred.AddProofByProvider(sp, resolver))
	assert.NoError(t, cred.Verify(resolver))

	fetched := errors.New("the list was fetched")
	noFetch := WithStatusListHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, fetched })})
	err = cred.Verify(resolver, WithCheckRevocation(), noFetch)
	assert.ErrorIs(t, err, ErrNotCompactedForm)
	assert.ErrorContains(t, err, "statusSize")
	assert.NotErrorIs(t, err, fetched)
}
