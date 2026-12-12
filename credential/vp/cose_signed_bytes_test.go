package vp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// A built vp+cose keeps the payload it encoded, not the caller's maps: a
// change to a nested CustomFields map after building or after signing shows
// in neither ExtractField nor GetContents, a change through a value
// ExtractField returned does not reach GetContents, and GetContents is the payload of
// the signed message byte for byte. nonce and aud added at signing show in
// ExtractField, and every other value stays as written, an integer past 2^53
// included.
func TestCOSEPresentation_BuiltKeepsTheSignedPayload(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:example:cose-vp-signed-bytes"
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, mustP256VM(t, did, "key-1", &key.PublicKey)))
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}

	meta := map[string]interface{}{"k": "v"}
	contents := coseVPContents(did)
	contents.CustomFields = map[string]interface{}{"meta": meta, "big": uint64(1152921504606846977)}
	pres, err := vp.NewCOSEPresentation(contents, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}

	meta["k"] = "changed after building"
	if got := pres.ExtractField("meta.k"); got != "v" {
		t.Fatalf("before signing: ExtractField = %v, want v", got)
	}
	if err := pres.AddProofByProvider(provider, vp.WithChallenge("n-0001"), vp.WithDomain("https://rp.example")); err != nil {
		t.Fatal(err)
	}
	meta["k"] = "changed after signing"

	// The challenge and domain given at signing are in what the presentation
	// reports, not only in what it signed.
	if got := pres.ExtractField("nonce"); got != "n-0001" {
		t.Fatalf("ExtractField(nonce) = %v, want n-0001", got)
	}
	if got := pres.ExtractField("aud"); got != "https://rp.example" {
		t.Fatalf("ExtractField(aud) = %v, want https://rp.example", got)
	}

	if got := pres.ExtractField("meta.k"); got != "v" {
		t.Fatalf("after signing: ExtractField = %v, want v", got)
	}
	contentsJSON, err := pres.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Meta  struct{ K string } `json:"meta"`
		Big   json.Number        `json:"big"`
		Nonce string             `json:"nonce"`
	}
	if err := json.Unmarshal(contentsJSON, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Meta.K != "v" || doc.Big != "1152921504606846977" || doc.Nonce != "n-0001" {
		t.Fatalf("GetContents = %s, want meta.k v, big 1152921504606846977, nonce n-0001", contentsJSON)
	}
	// A change through a value ExtractField returned does not reach
	// GetContents either.
	pres.ExtractField("meta").(map[string]interface{})["k"] = "changed through ExtractField"
	if again, err := pres.GetContents(); err != nil || string(again) != string(contentsJSON) {
		t.Fatalf("GetContents after a change through ExtractField = %s, %v; want %s", again, err, contentsJSON)
	}
	raw, err := pres.Serialize()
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

// signedCOSEPresentation is a vp+cose signed with challenge n-0001 that
// carries one vc+cose, and the options that verify it with the credential.
// type has two entries, so it stays an array a caller can change in place.
func signedCOSEPresentation(t *testing.T) (*vp.COSEPresentation, []vp.PresentationOpt) {
	t.Helper()
	const (
		issuerDID = "did:example:cose-read-issuer"
		holderDID = "did:example:cose-read-holder"
	)
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(
		vmpkg.NewDIDDocument(issuerDID, mustP256VM(t, issuerDID, "key-1", &issuerKey.PublicKey)),
		vmpkg.NewDIDDocument(holderDID, mustP256VM(t, holderDID, "key-1", &holderKey.PublicKey)),
	)
	issuerProv, err := signer.NewP256Provider(issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	holderProv, err := signer.NewP256Provider(holderKey)
	if err != nil {
		t.Fatal(err)
	}

	cred, err := vc.NewCOSECredential(vc.CredentialContents{
		Context:   []interface{}{"https://www.w3.org/ns/credentials/v2", examplesV2},
		Types:     []string{"VerifiableCredential", "MembershipCredential"},
		Issuer:    issuerDID,
		ValidFrom: time.Now().Add(-time.Hour),
		Subject:   []vc.Subject{{ID: "did:example:subject"}},
	}, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(issuerProv); err != nil {
		t.Fatal(err)
	}
	contents := coseVPContents(holderDID)
	contents.Types = []string{"VerifiablePresentation", "ExamplePresentation"}
	contents.VerifiableCredentials = []vc.Credential{cred}
	pres, err := vp.NewCOSEPresentation(contents, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver), vp.WithDomain(testVerifierAudience))
	if err != nil {
		t.Fatal(err)
	}
	if err := pres.AddProofByProvider(holderProv, vp.WithChallenge("n-0001")); err != nil {
		t.Fatal(err)
	}
	return pres, []vp.PresentationOpt{
		vp.WithResolver(resolver), vp.WithExpectedChallenge("n-0001"), vp.WithExpectedDomain(testVerifierAudience),
		vp.WithVCValidation(vc.WithCheckExpiration()), vp.WithCheckExpiration(),
	}
}

// changeReadValues changes, through values ExtractField returned, the type
// the key purpose is read from and the credential WithVCValidation verifies.
func changeReadValues(t *testing.T, p *vp.COSEPresentation) {
	t.Helper()
	p.ExtractField("type").([]interface{})[0] = "VerifiableCredential"
	envelope := p.ExtractField("verifiableCredential").([]interface{})[0].(map[string]interface{})
	if !strings.HasPrefix(envelope["id"].(string), "data:application/vc+cose;base64,") {
		t.Fatalf("enveloped credential id = %.48q", envelope["id"])
	}
	envelope["id"] = "data:application/vc+cose;base64,AAAA"
}

// What a caller does to a value ExtractField returned changes no check of a
// vp+cose, built and signed or parsed: the type the key purpose is read from
// and the credentials WithVCValidation verifies stay as signed.
func TestCOSEPresentation_ChecksIgnoreChangesToReadValues(t *testing.T) {
	t.Run("built", func(t *testing.T) {
		pres, opts := signedCOSEPresentation(t)
		if err := pres.Verify(opts...); err != nil {
			t.Fatalf("before any change: %v", err)
		}
		changeReadValues(t, pres)
		if err := pres.Verify(opts...); err != nil {
			t.Fatalf("after changing values ExtractField returned: %v", err)
		}
	})
	t.Run("parsed", func(t *testing.T) {
		pres, opts := signedCOSEPresentation(t)
		raw, err := pres.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := vp.ParseCOSEPresentation(raw.([]byte))
		if err != nil {
			t.Fatal(err)
		}
		if err := parsed.Verify(opts...); err != nil {
			t.Fatalf("before any change: %v", err)
		}
		changeReadValues(t, parsed)
		if err := parsed.Verify(opts...); err != nil {
			t.Fatalf("after changing values ExtractField returned: %v", err)
		}
	})
}

// A parsed vp+cose keeps its own copy of the input: zeroing the caller's
// slice afterwards changes neither Verify nor GetContents.
func TestCOSEPresentation_ParsedOwnsItsInput(t *testing.T) {
	pres, opts := signedCOSEPresentation(t)
	raw, err := pres.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	in := raw.([]byte)
	parsed, err := vp.ParseCOSEPresentation(in)
	if err != nil {
		t.Fatal(err)
	}
	want, err := parsed.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	clear(in)
	if err := parsed.Verify(opts...); err != nil {
		t.Fatalf("after the input was zeroed: %v", err)
	}
	if got, err := parsed.GetContents(); err != nil || string(got) != string(want) {
		t.Fatalf("GetContents after the input was zeroed = %q, %v; want %s", got, err, want)
	}
}
