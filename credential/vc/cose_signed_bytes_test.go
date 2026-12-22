package vc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// A built vc+cose keeps the payload it encoded, not the caller's maps: a
// change to a nested CustomFields map after building or after signing shows
// in neither ExtractField nor GetContents, a change through a value
// ExtractField returned does not reach GetContents, and GetContents is the payload of
// the signed message byte for byte.
func TestCOSECredential_BuiltKeepsTheSignedPayload(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-signed-bytes"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}

	address := map[string]interface{}{"city": "Hanoi"}
	contents := coseContents(did)
	contents.Subject[0].CustomFields = map[string]interface{}{"address": address}
	cred, err := vc.NewCOSECredential(contents, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}

	address["city"] = "changed after building"
	if got := cred.ExtractField("credentialSubject.address.city"); got != "Hanoi" {
		t.Fatalf("before signing: ExtractField = %v, want Hanoi", got)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatal(err)
	}
	address["city"] = "changed after signing"

	if got := cred.ExtractField("credentialSubject.address.city"); got != "Hanoi" {
		t.Fatalf("after signing: ExtractField = %v, want Hanoi", got)
	}
	contentsJSON, err := cred.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		CredentialSubject struct {
			Address struct{ City string } `json:"address"`
		} `json:"credentialSubject"`
	}
	if err := json.Unmarshal(contentsJSON, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.CredentialSubject.Address.City != "Hanoi" {
		t.Fatalf("GetContents city = %q, want Hanoi", doc.CredentialSubject.Address.City)
	}
	// A change through a value ExtractField returned does not reach
	// GetContents either.
	cred.ExtractField("credentialSubject.address").(map[string]interface{})["city"] = "changed through ExtractField"
	if again, err := cred.GetContents(); err != nil || string(again) != string(contentsJSON) {
		t.Fatalf("GetContents after a change through ExtractField = %s, %v; want %s", again, err, contentsJSON)
	}
	raw, err := cred.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cose.Parse1(raw.([]byte))
	if err != nil {
		t.Fatal(err)
	}
	if string(contentsJSON) != string(msg.Payload) {
		t.Fatalf("GetContents is not the signed payload:\n got %s\nwant %s", contentsJSON, msg.Payload)
	}
}

// failingTransport refuses every request, so a status check that would fetch
// a list fails here instead of reaching the network.
type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no network in this test")
}

// What a caller does to a value ExtractField returned changes no check of a
// parsed vc+cose: the issuer the signer is bound to, the type the key purpose
// is read from and the credentialStatus entries all stay as signed.
func TestCOSECredential_ChecksIgnoreChangesToReadValues(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-read-values"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	payload, err := json.Marshal(map[string]interface{}{
		"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		"type":              []interface{}{"VerifiableCredential", "AlumniCredential"},
		"issuer":            map[string]interface{}{"id": did},
		"validFrom":         time.Now().Add(-time.Hour).Format(time.RFC3339),
		"validUntil":        time.Now().Add(time.Hour).Format(time.RFC3339),
		"credentialSubject": map[string]interface{}{"id": "did:example:subject"},
		// A type the SDK does not read: WithCheckRevocation skips it and
		// fetches nothing.
		"credentialStatus": map[string]interface{}{"id": "urn:uuid:status-1", "type": "ExampleStatusEntry"},
	})
	if err != nil {
		t.Fatal(err)
	}
	prot := cose.Protected{
		Alg: cose.AlgES256, ContentType: "application/vc", Kid: did + "#key-1", Typ: "application/vc+cose",
		Claims: &cose.CWTClaims{Iat: cose.IntDate(time.Now().Add(-time.Minute).Unix())},
	}
	msg, err := cose.Sign1(prot, payload, signP256COSE(key))
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.ParseCOSECredential(msg)
	if err != nil {
		t.Fatal(err)
	}
	opts := []vc.CredentialOpt{
		vc.WithResolver(resolver), vc.WithCheckExpiration(), vc.WithCheckRevocation(),
		vc.WithStatusListHTTPClient(&http.Client{Transport: failingTransport{}}),
	}
	if err := cred.Verify(opts...); err != nil {
		t.Fatalf("before any change: %v", err)
	}

	cred.ExtractField("issuer").(map[string]interface{})["id"] = "did:example:someone-else"
	cred.ExtractField("type").([]interface{})[0] = "VerifiablePresentation"
	status := cred.ExtractField("credentialStatus").(map[string]interface{})
	status["type"] = "BitstringStatusListEntry" // and no statusListIndex

	if err := cred.Verify(opts...); err != nil {
		t.Fatalf("after changing values ExtractField returned: %v", err)
	}
}

// signedCOSECredential is a vc+cose built and signed with two types, so type
// stays an array a caller can change in place, and a subject address two maps
// deep, and its resolver.
func signedCOSECredential(t *testing.T) (*vc.COSECredential, vc.CredentialOpt) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-built-read-values"
	resolver := vc.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey))))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	contents := coseContents(did)
	contents.Subject[0].CustomFields["address"] = map[string]interface{}{"city": "Hanoi"}
	cred, err := vc.NewCOSECredential(contents, vc.WithVerificationMethodKey("key-1"), resolver)
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(provider); err != nil {
		t.Fatal(err)
	}
	return cred, resolver
}

// A built and signed vc+cose decides as a parsed one does: a value changed
// through ExtractField changes no check.
func TestCOSECredential_BuiltChecksIgnoreChangesToReadValues(t *testing.T) {
	cred, resolver := signedCOSECredential(t)
	if err := cred.Verify(resolver, vc.WithCheckExpiration()); err != nil {
		t.Fatalf("before any change: %v", err)
	}
	cred.ExtractField("type").([]interface{})[0] = "VerifiablePresentation"
	if err := cred.Verify(resolver, vc.WithCheckExpiration()); err != nil {
		t.Fatalf("after changing values ExtractField returned: %v", err)
	}
}

// ExtractField copies the whole value it returns: a change two maps deep
// reaches neither the next ExtractField, GetContents nor Verify, on a built
// vc+cose or a parsed one.
func TestCOSECredential_NestedChangeToReadValueStaysOut(t *testing.T) {
	built, resolver := signedCOSECredential(t)
	raw, err := built.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := vc.ParseCOSECredential(raw.([]byte))
	if err != nil {
		t.Fatal(err)
	}
	for name, cred := range map[string]*vc.COSECredential{"built": built, "parsed": parsed} {
		t.Run(name, func(t *testing.T) {
			want, err := cred.GetContents()
			if err != nil {
				t.Fatal(err)
			}
			subject := cred.ExtractField("credentialSubject").(map[string]interface{})
			subject["address"].(map[string]interface{})["city"] = "Changed"

			if got := cred.ExtractField("credentialSubject.address.city"); got != "Hanoi" {
				t.Fatalf("next ExtractField(credentialSubject.address.city) = %v, want Hanoi", got)
			}
			if got, err := cred.GetContents(); err != nil || string(got) != string(want) {
				t.Fatalf("GetContents after the change = %q, %v; want %s", got, err, want)
			}
			if err := cred.Verify(resolver, vc.WithCheckExpiration()); err != nil {
				t.Fatalf("after the change: %v", err)
			}
		})
	}
}

// A parsed vc+cose keeps its own copy of the input: zeroing the caller's
// slice afterwards changes neither Verify nor GetContents.
func TestCOSECredential_ParsedOwnsItsInput(t *testing.T) {
	cred, resolver := signedCOSECredential(t)
	raw, err := cred.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	in := raw.([]byte)
	parsed, err := vc.ParseCOSECredential(in)
	if err != nil {
		t.Fatal(err)
	}
	want, err := parsed.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	clear(in)
	if err := parsed.Verify(resolver); err != nil {
		t.Fatalf("after the input was zeroed: %v", err)
	}
	if got, err := parsed.GetContents(); err != nil || string(got) != string(want) {
		t.Fatalf("GetContents after the input was zeroed = %q, %v; want %s", got, err, want)
	}
}
