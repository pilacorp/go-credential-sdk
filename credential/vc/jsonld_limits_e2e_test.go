package vc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// signedVC issues a P-256-signed VC with nExtra dummy credentialSubject claims,
// returning the parsed credential and a resolver that can verify it.
func signedVC(t *testing.T, nExtra int) (*vc.JSONCredential, vmpkg.ResolverProvider) {
	t.Helper()
	const issuerDID = "did:example:limits-issuer"

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen p256: %v", err)
	}
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatalf("p256 provider: %v", err)
	}
	vm, err := vmpkg.NewP256VM(issuerDID, "key-1", &priv.PublicKey)
	if err != nil {
		t.Fatalf("p256 vm: %v", err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(issuerDID, vm))

	// Build the subject with nExtra claims.
	subject := map[string]interface{}{
		"id":   "did:example:subject",
		"name": "Nguyen Van A",
	}
	for i := 0; i < nExtra; i++ {
		subject[fmt.Sprintf("extra%d", i)] = fmt.Sprintf("value%d", i)
	}

	doc := map[string]interface{}{
		"@context": []interface{}{
			"https://www.w3.org/ns/credentials/v2",
			map[string]interface{}{"@vocab": "https://example.org/vocab#"},
		},
		"id":                "urn:uuid:limits-vc-001",
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            issuerDID,
		"validFrom":         "2026-01-01T00:00:00Z",
		"credentialSubject": subject,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	cred, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := cred.AddProofByProvider(prov, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return cred, resolver
}

// TestWithJSONLDLimits_VC_OverLimit verifies that a signed VC with more values
// than MaxValues, or longer paths than MaxPathBytes, is refused with the error
// of that limit, and that json-gold is not reached (pre-scan takes
// microseconds; proof verification takes milliseconds).
func TestWithJSONLDLimits_VC_OverLimit(t *testing.T) {
	cred, _ := signedVC(t, 200) // 200 extra claims → total >> 50

	// Both limits are checked before the proof's DID is resolved.
	for limit, want := range map[processor.JSONLDLimits]error{
		{MaxValues: 50}:      processor.ErrTooManyValues,
		{MaxPathBytes: 1000}: processor.ErrPathsTooLong,
	} {
		err := cred.Verify(vc.WithResolver(failingResolver{t}), vc.WithJSONLDLimits(limit))
		if !errors.Is(err, want) {
			t.Errorf("%+v: err = %v, want %v", limit, err, want)
		}
	}
}

// failingResolver fails the test when a DID is resolved.
type failingResolver struct{ t *testing.T }

func (r failingResolver) ResolveDocument(context.Context, string) (*vmpkg.DIDDocument, error) {
	r.t.Fatal("DID resolved before the value limit was checked")
	return nil, errors.New("unreachable")
}

// scopedVC signs a credential whose subject holds 30 objects under p, a term
// with a scoped context.
func scopedVC(t *testing.T) (*vc.JSONCredential, vmpkg.ResolverProvider) {
	t.Helper()
	const issuerDID = "did:example:limits-issuer"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := vmpkg.NewP256VM(issuerDID, "key-1", &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(issuerDID, vm))
	items := make([]interface{}, 30)
	for i := range items {
		items[i] = map[string]interface{}{"q": "v"}
	}
	raw, err := json.Marshal(map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", map[string]interface{}{
			"@vocab": "https://example.org/vocab#",
			"p":      map[string]interface{}{"@id": "https://example.org/vocab#p", "@context": map[string]interface{}{"q": "https://example.org/vocab#q"}},
		}},
		"type": []interface{}{"VerifiableCredential"}, "issuer": issuerDID, "validFrom": "2026-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{"id": "did:example:subject", "p": items},
	})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(prov, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return cred, resolver
}

// The proof's canonicalization takes the limit: a credential whose signature
// does not hold is refused for the limit, before the signature is checked.
func TestWithJSONLDLimits_VC_ScopedContextUses(t *testing.T) {
	cred, resolver := scopedVC(t)
	raw, err := cred.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	proof := doc["proof"].(map[string]interface{})
	pv := proof["proofValue"].(string)
	last := "2"
	if pv[len(pv)-1] == '2' {
		last = "3"
	}
	proof["proofValue"] = pv[:len(pv)-1] + last // still base58btc, signature broken
	tampered, _ := json.Marshal(doc)
	forged, err := vc.ParseJSONCredential(tampered)
	if err != nil {
		t.Fatal(err)
	}
	err = forged.Verify(vc.WithResolver(resolver), vc.WithKnownContexts(doc["@context"]),
		vc.WithJSONLDLimits(processor.JSONLDLimits{MaxScopedContextUses: 20}))
	if !errors.Is(err, processor.ErrTooManyScopedContextUses) {
		t.Fatalf("err = %v, want ErrTooManyScopedContextUses", err)
	}
	if err := cred.Verify(vc.WithResolver(resolver), vc.WithKnownContexts(doc["@context"])); err != nil {
		t.Fatalf("no limit: %v", err)
	}
}

// The compacted-form check takes the limit: the holder writes the key as p's
// IRI, which keeps the proof and applies no scoped context in expansion, but
// compaction selects p and applies it.
func TestWithJSONLDLimits_VC_ScopedContextUsesInCompaction(t *testing.T) {
	cred, resolver := scopedVC(t)
	raw, err := cred.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	subject := doc["credentialSubject"].(map[string]interface{})
	subject["https://example.org/vocab#p"] = subject["p"]
	delete(subject, "p")
	raw, _ = json.Marshal(doc)
	rewritten, err := vc.ParseJSONCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	err = rewritten.Verify(vc.WithResolver(resolver), vc.WithKnownContexts(doc["@context"]), vc.WithJSONLDLimits(processor.JSONLDLimits{MaxScopedContextUses: 20}))
	if !errors.Is(err, processor.ErrTooManyScopedContextUses) {
		t.Fatalf("err = %v, want ErrTooManyScopedContextUses", err)
	}
}

// On a vc+jwt, a vc+cose and a JwtProof2020 the only expansion is the data
// model's, and it takes the verifier's limits. Reaching one is no verdict on
// the document.
func TestWithJSONLDLimits_VC_TheDataModelCheck(t *testing.T) {
	did, priv, resolver := joseSetup(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	doc := func(issuer string) map[string]interface{} {
		items := make([]interface{}, 30)
		for i := range items {
			items[i] = map[string]interface{}{"q": "v"}
		}
		return map[string]interface{}{
			"@context": []interface{}{contextV2, map[string]interface{}{"p": map[string]interface{}{
				"@id": "https://example.org/#p", "@context": map[string]interface{}{"q": "https://example.org/#q"}}}},
			"type": []interface{}{"VerifiableCredential"}, "issuer": issuer,
			"credentialSubject": map[string]interface{}{"id": "did:example:subject", "p": items},
		}
	}
	for name, verify := range map[string]func(opt vc.CredentialOpt) error{
		"vc+jwt": func(opt vc.CredentialOpt) error {
			_, err := vc.ParseJOSECredential(signJOSEByHand(t, prov, "vc+jwt", did+"#key-1", doc(did)), vc.WithVerifyProof(), vc.WithResolver(resolver), opt)
			return err
		},
		"vc+cose": func(opt vc.CredentialOpt) error {
			_, err := vc.ParseCOSECredential(signedCOSEPayload(t, did, priv, doc(did)), vc.WithVerifyProof(), vc.WithResolver(resolver), opt)
			return err
		},
		"JwtProof2020": func(opt vc.CredentialOpt) error {
			signed := doc(expiryTestDID)
			token, resolver := signExpiryJWT(t, map[string]interface{}{"iss": expiryTestDID, "vc": signed})
			signed["proof"] = map[string]interface{}{"type": "JwtProof2020", "jwt": token}
			raw, err := json.Marshal(signed)
			if err != nil {
				t.Fatal(err)
			}
			_, err = vc.ParseJSONCredential(raw, vc.WithVerifyProof(), vc.WithResolver(resolver), opt)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := verify(vc.WithJSONLDLimits(processor.JSONLDLimits{})); err != nil {
				t.Fatalf("no limit: %v", err)
			}
			for limit, want := range map[processor.JSONLDLimits]error{
				{MaxScopedContextUses: 20}: processor.ErrTooManyScopedContextUses,
				{MaxValues: 20}:            processor.ErrTooManyValues,
				{MaxPathBytes: 200}:        processor.ErrPathsTooLong,
			} {
				if err := verify(vc.WithJSONLDLimits(limit)); !errors.Is(err, want) || errors.Is(err, vc.ErrNonConformingDocument) {
					t.Errorf("%+v: err = %v, want %v alone", limit, err, want)
				}
			}
		})
	}
}

// A token over MaxPathBytes is refused.
func TestWithJSONLDLimits_VC_ATokenOverMaxPathBytes(t *testing.T) {
	did, priv, resolver := joseSetup(t)
	prov, err := signer.NewP256Provider(priv)
	if err != nil {
		t.Fatal(err)
	}
	values := make([]interface{}, 100)
	for i := range values {
		values[i] = "v"
	}
	verify := func(datatype string, limits processor.JSONLDLimits) error {
		token := signJOSEByHand(t, prov, "vc+jwt", did+"#key-1", map[string]interface{}{
			"@context": []interface{}{contextV2, map[string]interface{}{"q": map[string]interface{}{"@id": "https://example.org/#q", "@type": datatype}}},
			"type":     []interface{}{"VerifiableCredential"}, "issuer": did,
			"credentialSubject": map[string]interface{}{"id": "did:example:subject", "q": values},
		})
		_, err := vc.ParseJOSECredential(token, vc.WithVerifyProof(), vc.WithResolver(resolver), vc.WithJSONLDLimits(limits))
		return err
	}
	long, limits := "https://example.org/"+strings.Repeat("a", 2000), processor.JSONLDLimits{MaxPathBytes: 50_000}
	if err := verify(long, processor.JSONLDLimits{}); err != nil {
		t.Errorf("no limit: %v", err)
	}
	if err := verify("https://example.org/a", limits); err != nil {
		t.Errorf("a short datatype: %v", err)
	}
	if err := verify(long, limits); !errors.Is(err, processor.ErrPathsTooLong) {
		t.Errorf("err = %v, want ErrPathsTooLong", err)
	}
}

// VerifyDetachedProof takes the limits as VerifyProof does.
func TestWithJSONLDLimits_DetachedProof(t *testing.T) {
	cred, resolver := scopedVC(t)
	ser, err := cred.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	body := jsonmap.JSONMap(ser.(map[string]interface{}))
	pb, _ := json.Marshal(body["proof"])
	var proof dto.Proof
	if err := json.Unmarshal(pb, &proof); err != nil {
		t.Fatal(err)
	}
	delete(body, "proof")
	err = body.VerifyDetachedProof(resolver, &proof, jsonmap.WithJSONLDOptions(processor.JSONLDOptions{JSONLDLimits: processor.JSONLDLimits{MaxScopedContextUses: 20}}))
	if !errors.Is(err, processor.ErrTooManyScopedContextUses) {
		t.Fatalf("err = %v, want ErrTooManyScopedContextUses", err)
	}
}
