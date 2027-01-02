package vc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	credentialstatus "github.com/pilacorp/go-credential-sdk/credential/common/credential-status"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/common/util"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

const entriesIssuer = "did:example:status-issuer"

// serveSignedStatusList serves one signed revocation list with the given bits
// set, and counts how many times it is fetched.
func serveSignedStatusList(t *testing.T, set ...int) (url string, resolver verificationmethod.ResolverProvider, hits *atomic.Int32) {
	t.Helper()
	return serveStatusList(t, 1, set...)
}

// serveStatusList is serveSignedStatusList with a proof set of the given size.
func serveStatusList(t *testing.T, proofs int, set ...int) (url string, resolver verificationmethod.ResolverProvider, hits *atomic.Int32) {
	t.Helper()
	url, resolver, hits, _ = serveListUnder(t, []interface{}{"https://www.w3.org/ns/credentials/v2"}, proofs, set...)
	return url, resolver, hits
}

// serveListUnder is serveStatusList for a list under the given @context; it
// also returns the @context as signed.
func serveListUnder(t *testing.T, context []interface{}, proofs int, set ...int) (url string, resolver verificationmethod.ResolverProvider, hits *atomic.Int32, signedContext interface{}) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	vm, err := verificationmethod.NewP256VM(entriesIssuer, "key-1", &priv.PublicKey)
	require.NoError(t, err)
	resolver = verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(entriesIssuer, vm))

	bits := make([]byte, 16384)
	for _, pos := range set {
		bits[pos/8] |= 1 << uint(7-pos%8)
	}
	encoded, err := util.CompressToBase64URL(bits)
	require.NoError(t, err)

	now := time.Now().UTC()
	list := jsonmap.JSONMap{
		"@context":   context,
		"type":       []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"issuer":     entriesIssuer,
		"validFrom":  now.Add(-time.Hour).Format(time.RFC3339),
		"validUntil": now.Add(time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{
			"type":          "BitstringStatusList",
			"statusPurpose": "revocation",
			"encodedList":   "u" + encoded,
		},
	}
	sp, err := signer.NewP256Provider(priv)
	require.NoError(t, err)
	for range proofs {
		require.NoError(t, list.AddECDSAProof(sp, entriesIssuer+"#key-1", "assertionMethod"))
	}

	hits = &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]interface{}(list))
	}))
	t.Cleanup(server.Close)
	credentialstatus.SetDefaultHTTPClient(&http.Client{Timeout: 10 * time.Second})
	t.Cleanup(func() { credentialstatus.SetDefaultHTTPClient(nil) })
	return server.URL, resolver, hits, list["@context"]
}

// The contexts a verifier approves for credentials are approved for the
// status lists they name: a list under the issuer's own context is refused
// without them (VC Data Integrity 1.0 §4.6) and read with them.
func TestCheckRevocation_ListContextApprovedWithTheCredential(t *testing.T) {
	url, resolver, _, signed := serveListUnder(t, []interface{}{"https://www.w3.org/ns/credentials/v2",
		map[string]interface{}{"listNote": "https://issuer.example/listNote"}}, 1, 9)
	data := CredentialData{"issuer": entriesIssuer, "credentialStatus": revocationEntry(url, "9")}
	assert.ErrorIs(t, checkRevocation(data, &credentialOptions{resolver: resolver}, afterProof{}), ErrUnknownContext)
	err := checkRevocation(data, getOptions(WithResolver(resolver), WithKnownContexts(signed)), afterProof{})
	assert.ErrorContains(t, err, "credential status is set")
}

func revocationEntry(url, index string) map[string]interface{} {
	return map[string]interface{}{
		"type":                 "BitstringStatusListEntry",
		"statusPurpose":        "revocation",
		"statusListCredential": url,
		"statusListIndex":      index,
	}
}

// TestCheckRevocation_StatusArray_EveryEntryRead checks that each entry of a
// credentialStatus set is read: the first entry's bit is clear, the second's
// is set, and the credential is refused for the second.
func TestCheckRevocation_StatusArray_EveryEntryRead(t *testing.T) {
	url, resolver, _ := serveSignedStatusList(t, 9)
	data := CredentialData{
		"issuer":           entriesIssuer,
		"credentialStatus": []interface{}{revocationEntry(url, "3"), revocationEntry(url, "9")},
	}
	err := checkRevocation(data, &credentialOptions{resolver: resolver}, afterProof{})
	assert.ErrorContains(t, err, "credentialStatus[1]")
	assert.ErrorContains(t, err, "credential status is set")

	data["credentialStatus"] = []interface{}{revocationEntry(url, "3"), revocationEntry(url, "4")}
	assert.NoError(t, checkRevocation(data, &credentialOptions{resolver: resolver}, afterProof{}))
}

// TestCheckRevocation_StatusArray_ListFetchedOnce checks that entries sharing a
// status list cost one fetch between them.
func TestCheckRevocation_StatusArray_ListFetchedOnce(t *testing.T) {
	url, resolver, hits := serveSignedStatusList(t)
	entries := make([]interface{}, 100)
	for i := range entries {
		entries[i] = revocationEntry(url, "5")
	}
	require.NoError(t, checkRevocation(CredentialData{"issuer": entriesIssuer, "credentialStatus": entries}, &credentialOptions{resolver: resolver}, afterProof{}))
	assert.Equal(t, int32(1), hits.Load(), "status list fetches")
}

// The status lists of a credential share what was read of the issuer's DID document.
func TestCheckRevocation_StatusListsResolveTheIssuerOnce(t *testing.T) {
	url, resolver, hits := serveSignedStatusList(t)
	counting := &countingResolver{ResolverProvider: resolver}
	entries := []interface{}{revocationEntry(url, "5"), revocationEntry(url+"?again", "5")}
	require.NoError(t, checkRevocation(CredentialData{"issuer": entriesIssuer, "credentialStatus": entries}, &credentialOptions{resolver: counting}, afterProof{}))
	assert.Equal(t, int32(2), hits.Load(), "status list fetches")
	assert.Equal(t, 1, counting.asked, "resolutions of the issuer")
}

// countingResolver counts the documents asked for.
type countingResolver struct {
	verificationmethod.ResolverProvider
	asked int
}

func (c *countingResolver) ResolveDocument(ctx context.Context, did string) (*verificationmethod.DIDDocument, error) {
	c.asked++
	return c.ResolverProvider.ResolveDocument(ctx, did)
}

// TestCheckRevocation_StatusListProofCap checks that the credential's proof
// cap also bounds the proof set of a status list it fetches.
func TestCheckRevocation_StatusListProofCap(t *testing.T) {
	url, resolver, _ := serveStatusList(t, 2)
	data := CredentialData{"issuer": entriesIssuer, "credentialStatus": revocationEntry(url, "3")}
	assert.ErrorIs(t, checkRevocation(data, &credentialOptions{resolver: resolver, maxProofs: 1}, afterProof{}), jsonmap.ErrTooManyProofs)
	assert.NoError(t, checkRevocation(data, &credentialOptions{resolver: resolver, maxProofs: 2}, afterProof{}))
}

// The JSON-LD limits of the credential bound the work of each status list it
// fetches: values and paths are counted before the DID of the list is resolved,
// scoped contexts while it is canonicalized.
func TestCheckRevocation_StatusListJSONLDLimits(t *testing.T) {
	url, resolver, _ := serveSignedStatusList(t)
	data := CredentialData{"issuer": entriesIssuer, "credentialStatus": revocationEntry(url, "3")}
	check := func(r verificationmethod.ResolverProvider, limits processor.JSONLDLimits) error {
		return checkRevocation(data, getOptions(WithResolver(r), WithJSONLDLimits(limits)), afterProof{})
	}
	assert.NoError(t, check(resolver, processor.JSONLDLimits{MaxValues: 100, MaxPathBytes: 10000, MaxScopedContextUses: 100}))
	noDID := verificationmethod.NewStaticResolver()
	assert.ErrorIs(t, check(noDID, processor.JSONLDLimits{MaxValues: 5}), processor.ErrTooManyValues)
	assert.ErrorIs(t, check(noDID, processor.JSONLDLimits{MaxPathBytes: 50}), processor.ErrPathsTooLong)
	assert.ErrorIs(t, check(resolver, processor.JSONLDLimits{MaxScopedContextUses: 1}), processor.ErrTooManyScopedContextUses)
}

// TestCheckRevocation_MaxStatusLists checks that a credential naming more
// lists than the cap is refused before any list is fetched, and that entries
// sharing a list count once.
func TestCheckRevocation_MaxStatusLists(t *testing.T) {
	urlA, resolver, hitsA := serveSignedStatusList(t)
	urlB, _, hitsB := serveSignedStatusList(t)
	two := CredentialData{"issuer": entriesIssuer, "credentialStatus": []interface{}{revocationEntry(urlA, "3"), revocationEntry(urlB, "3")}}
	assert.ErrorIs(t, checkRevocation(two, &credentialOptions{resolver: resolver, maxStatusLists: 1}, afterProof{}), ErrTooManyStatusLists)
	assert.Zero(t, hitsA.Load()+hitsB.Load(), "status list fetches")

	one := CredentialData{"issuer": entriesIssuer, "credentialStatus": []interface{}{revocationEntry(urlA, "3"), revocationEntry(urlA, "4")}}
	assert.NoError(t, checkRevocation(one, &credentialOptions{resolver: resolver, maxStatusLists: 1}, afterProof{}))
}

// TestStatusLists_ListDroppedAfterLastEntry checks that a verified list is
// released once no later entry reads it, so a credential naming many lists
// does not hold all of them at once.
func TestStatusLists_ListDroppedAfterLastEntry(t *testing.T) {
	url, resolver, hits := serveSignedStatusList(t)
	lists := &statusLists{
		client:    credentialstatus.NewClient(credentialstatus.WithResolver(resolver)),
		issuerDID: entriesIssuer,
		verified:  map[string]*credentialstatus.StatusList{},
		remaining: map[string]int{url: 2},
	}
	require.NoError(t, lists.check(url, "revocation", 1))
	assert.Len(t, lists.verified, 1, "kept for the second entry")
	require.NoError(t, lists.check(url, "revocation", 2))
	assert.Empty(t, lists.verified, "released after the last entry")
	assert.Equal(t, int32(1), hits.Load())
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// authen-service's old list form, an encodedList with no multibase prefix, is
// read under WithLegacyStatusList only, for a credential of either format.
func TestCheckRevocation_ListWithoutMultibasePrefix(t *testing.T) {
	const listURL = "https://status.example.test/0"
	sp, opts := p256TestIssuer(t, entriesIssuer)
	resolver := opts[1] // opts[0] pins the kid, which a JWT takes at build time only

	bits := make([]byte, 16384)
	bits[1] = 0x80 // position 15: this form counts from the least significant bit
	encoded, err := util.CompressToBase64URL(bits)
	require.NoError(t, err)
	list := jsonmap.JSONMap{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":              []interface{}{"VerifiableCredential", "BitstringStatusListCredential"},
		"issuer":            entriesIssuer,
		"credentialSubject": map[string]interface{}{"type": "BitstringStatusList", "statusPurpose": "revocation", "encodedList": encoded},
	}
	require.NoError(t, list.AddECDSAProof(sp, entriesIssuer+"#key-1", "assertionMethod"))
	body, err := json.Marshal(list)
	require.NoError(t, err)
	credentialstatus.SetDefaultHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != listURL {
			return nil, errors.New("unexpected request for " + r.URL.String())
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})})
	t.Cleanup(func() { credentialstatus.SetDefaultHTTPClient(nil) })

	contents := func(index string) CredentialContents {
		return CredentialContents{
			Context:   []interface{}{"https://www.w3.org/ns/credentials/v2"},
			ID:        "urn:uuid:8c4e2a10-5a0f-4d0e-9a55-6f1f0d7c2b31",
			Types:     []string{"VerifiableCredential"},
			Issuer:    entriesIssuer,
			ValidFrom: time.Now().Add(-time.Hour),
			Subject:   []Subject{{ID: "did:example:subject"}},
			CredentialStatus: []Status{{
				ID: listURL + "#" + index, Type: "BitstringStatusListEntry", StatusPurpose: "revocation",
				StatusListIndex: index, StatusListCredential: listURL,
			}},
		}
	}
	type credential interface {
		Credential
		AddProofByProvider(signer.SignerProvider, ...CredentialOpt) error
	}
	for format, build := range map[string]func(CredentialContents) (credential, error){
		"JSON-LD": func(c CredentialContents) (credential, error) { return NewJSONCredential(c) },
		"JWT":     func(c CredentialContents) (credential, error) { return NewJWTCredential(vc11(c), resolver) },
	} {
		signed := func(index string) []byte {
			cred, err := build(contents(index))
			require.NoError(t, err, format)
			require.NoError(t, cred.AddProofByProvider(sp, resolver), format)
			out, err := cred.Serialize()
			require.NoError(t, err, format)
			if token, ok := out.(string); ok {
				return []byte(token)
			}
			raw, err := json.Marshal(out)
			require.NoError(t, err, format)
			return raw
		}
		check := func(index string, more ...CredentialOpt) error {
			_, err := ParseCredential(signed(index), append(more, WithVerifyProof(), WithCheckRevocation(), resolver)...)
			return err
		}
		assert.ErrorContains(t, check("15", WithLegacyStatusList()), "credential status is set for purpose", format)
		assert.NoError(t, check("17", WithLegacyStatusList()), format)
		assert.ErrorContains(t, check("17"), "WithLegacyStatusList", format)
	}
}

// The rule a verifier gives for keys holds for the key that signed a status list
// too, in either form, and without one a list of a revoked key is refused.
func TestCheckRevocation_ListSignedByARevokedKey(t *testing.T) {
	url, resolver, _ := serveSignedStatusList(t, 9)
	doc, err := resolver.ResolveDocument(context.Background(), entriesIssuer)
	require.NoError(t, err)
	revoked := time.Now().Add(-time.Hour)
	doc.VerificationMethod[0].Revoked = &revoked
	doc.VerificationMethod[0].RevocationReason = verificationmethod.ReasonSuperseded
	resolver = verificationmethod.NewStaticResolver(doc)

	data := CredentialData{"issuer": entriesIssuer, "credentialStatus": revocationEntry(url, "3")}
	assert.ErrorIs(t, checkRevocation(data, getOptions(WithResolver(resolver)), afterProof{}), verificationmethod.ErrKeyRevoked)
	assert.NoError(t, checkRevocation(data, getOptions(WithResolver(resolver), WithAcceptRevokedKeys(verificationmethod.ReasonSuperseded)), afterProof{}))
	assert.NoError(t, checkRevocation(data, getOptions(WithResolver(resolver), WithAcceptKey(func(k didresolver.KeyInfo) bool { return k.ID == doc.VerificationMethod[0].ID })), afterProof{}))
	assert.ErrorIs(t, checkRevocation(data, getOptions(WithResolver(resolver), WithAcceptKey(func(didresolver.KeyInfo) bool { return false })), afterProof{}), verificationmethod.ErrKeyRevoked)
	data["credentialStatus"] = revocationEntry(url, "9")
	assert.ErrorContains(t, checkRevocation(data, getOptions(WithResolver(resolver), WithAcceptRevokedKeys(verificationmethod.ReasonSuperseded)), afterProof{}), "credential status is set")
}
