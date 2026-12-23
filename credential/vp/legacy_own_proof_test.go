package vp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"testing"

	gcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// Presentations an older SDK signed with its own proof, all with test keys.
var legacyOwnProofVPs = map[string]string{
	// SDK v1.10.0, hex proofValue, over a member ("note") no context defines:
	// the lossy canonical form that release hashed dropped it.
	"hex, undefined term": `{"@context":["https://www.w3.org/ns/credentials/v2"],"holder":"did:example:vp-holder","id":"urn:uuid:5a4e8f8e-1111-4c1d-9e1e-000000000002","note":"old","proof":{"created":"2026-12-12T04:55:20Z","cryptosuite":"ecdsa-rdfc-2019","proofPurpose":"authentication","proofValue":"f1ed5309eb6108a10f54f318b098f141efca98b14406c48ffdf5a87190ab93692a9835107d51ce84c173840f68954d2c314915f5b324675b92c3041d994c99b401","type":"DataIntegrityProof","verificationMethod":"did:example:vp-holder#key-1"},"type":["VerifiablePresentation"]}`,
	// SDK v1.14.0, EcdsaSecp256k1Signature2019 over an @json array, which
	// piprate/json-gold v0.7.0 canonicalized to an error text.
	"EcdsaSecp256k1Signature2019 @json": `{"@context":["https://www.w3.org/ns/credentials/v2",{"claims":{"@id":"https://auth.example/claims","@type":"@json"}},"https://w3id.org/security/suites/secp256k1-2019/v1"],"claims":["role","user"],"holder":"did:example:vp-holder","id":"urn:uuid:5a4e8f8e-1111-4c1d-9e1e-000000000003","proof":{"created":"2026-12-12T04:55:36Z","jws":"eyJhbGciOiJFUzI1NksiLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCJdfQ..ZMHXdnwmz9E9JB70BKdcWzVZccaBc8u5oEALGJe6Q7QTLV_QUi082lrdkspgF9jZymfYJE59dC1Dvc1FiKSHRQ","proofPurpose":"authentication","type":"EcdsaSecp256k1Signature2019","verificationMethod":"did:example:vp-holder#key-1"},"type":["VerifiablePresentation"]}`,
	// SDK v1.14.0, ecdsa-rdfc-2019 with a multibase proofValue, same @json array.
	"ecdsa-rdfc-2019 multibase @json": `{"@context":["https://www.w3.org/ns/credentials/v2",{"claims":{"@id":"https://auth.example/claims","@type":"@json"}}],"claims":["role","user"],"holder":"did:example:vp-holder","id":"urn:uuid:5a4e8f8e-1111-4c1d-9e1e-000000000003","proof":{"created":"2026-12-12T04:55:36Z","cryptosuite":"ecdsa-rdfc-2019","proofPurpose":"authentication","proofValue":"zHzbJCkgXcgEjWjAC1ktWxre2ixA9rZaZ7JsjmCnGcWb7sPjmbCuiNexECjMf1NZh1gVt2SLLLVWGiMDgWxpCaxY","type":"DataIntegrityProof","verificationMethod":"did:example:vp-holder#key-2"},"type":["VerifiablePresentation"]}`,
	// SDK v1.15.1, JsonWebSignature2020 PS256 over the lossy form, no proof options.
	"JsonWebSignature2020 PS256": `{"@context":["https://www.w3.org/ns/credentials/v2"],"holder":"did:example:vp-holder","id":"urn:uuid:5a4e8f8e-1111-4c1d-9e1e-000000000004","proof":{"created":"2026-12-12T04:55:21Z","jws":"eyJhbGciOiJQUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..SsHWfuwqHnffRq9mx-XM-TGLtDFnicQMybK4ocAv9vyUQk4oaMRGNCRC9-CmmwV7rE0fnM2C6qLe6AnjbKoLKZx-Ur-LbduiLekJzDMoIyyWXTi80RVEj6_2cYLBw8fqw8tTlzR5LL57AygVV-xvDjOIrThKAcrBZdY6D5t3byovsNwS-mlxMlw3ubiQU4fodGd5y8o5M0yszJhz22kfzV_OK_vn5N5YiyDh50A547cnOipzvmrfs7Wg0ud-LP_7zjJ5QDbob6mgrnzxxJrDiYHsvcFECAE31lohmpzimmsFNYISc9HaHFGbAHRRYzkqOGNJ_9hu1_LlXi85kcBILg","proofPurpose":"authentication","type":"JsonWebSignature2020","verificationMethod":"did:example:vp-holder#key-3"},"type":["VerifiablePresentation"]}`,
}

const (
	legacyOwnProofHolder = "did:example:vp-holder"
	legacyOwnProofRSAN   = "sFKDCo8xVFfUKc61jFHo-iIRpQTnbN4dLWwdZH1qSvkWzHjaIWT17EJvhOqmQsx-bP-9iT5x-mgTjFWOwQpZ4YnH9A15ngbfZG0cMMQqOHuleNyl08iEX4EGcVBO9lWiOIGxhhOQ4xNOesHFSDPVlwlp2Q7HlyZ5gcbCixPJeRan8PIfcEwm_2YiM6cwLtbtrqqTRMtwdRjnrLzlkpSatk7OxF0ChM8wjY4NjOrqC5iL7v5iAkQi94kKQshc3dSATCv5u6CUlSAUgCtPkdt5qy3Nx7pbMYyIG6i7rq3R8EHbx_Ssyq6VrMCTSgmFiU0CPNNWBmo30lXvYl3n6phVGw"
	legacyOwnProofRSAE   = "AQAB"
)

// legacyOwnProofResolver resolves the holder of legacyOwnProofVPs: key-1
// secp256k1, key-2 P-256, key-3 RSA.
func legacyOwnProofResolver(t *testing.T) vmpkg.ResolverProvider {
	t.Helper()
	k1, err := gcrypto.HexToECDSA("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
	if err != nil {
		t.Fatal(err)
	}
	d, _ := new(big.Int).SetString("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721", 16)
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	k2, err := vmpkg.NewP256VM(legacyOwnProofHolder, "key-2", &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	nb, _ := base64.RawURLEncoding.DecodeString(legacyOwnProofRSAN)
	eb, _ := base64.RawURLEncoding.DecodeString(legacyOwnProofRSAE)
	k3 := vmpkg.NewRSAVM(legacyOwnProofHolder, "key-3", &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())})
	return vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(legacyOwnProofHolder,
		vmpkg.NewSecp256k1VM(legacyOwnProofHolder, "key-1", hex.EncodeToString(gcrypto.FromECDSAPub(&k1.PublicKey))), k2, k3))
}

// A presentation's own proof made by an older SDK verifies under
// vp.WithLegacyDocuments, as a credential's does under vc.WithLegacyDocuments,
// and stays refused without it or with vc.WithLegacyDocuments alone. A changed
// presentation is refused either way.
func TestVP_LegacyDocumentsVerifiesAnOldOwnProof(t *testing.T) {
	resolver := legacyOwnProofResolver(t)
	for name, raw := range legacyOwnProofVPs {
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatal(err)
		}
		verify := []vp.PresentationOpt{vp.WithVerifyProof(), vp.WithResolver(resolver), vp.WithKnownContexts(m["@context"])}

		if _, err := vp.ParsePresentation([]byte(raw), verify...); err == nil {
			t.Errorf("%s without WithLegacyDocuments: verified, want refused", name)
		}
		if _, err := vp.ParsePresentation([]byte(raw), append(verify, vp.WithLegacyDocuments())...); err != nil {
			t.Errorf("%s with WithLegacyDocuments: %v", name, err)
		}
		// vc.WithLegacyDocuments reaches the carried credentials only.
		if _, err := vp.ParsePresentation([]byte(raw), append(verify, vp.WithVCValidation(vc.WithLegacyDocuments()))...); err == nil {
			t.Errorf("%s with WithVCValidation(vc.WithLegacyDocuments()) only: verified, want refused", name)
		}
		tampered := strings.Replace(raw, `"id":"urn:uuid:5a4e8f8e-1111-4c1d-9e1e-`, `"id":"urn:uuid:5a4e8f8e-2222-4c1d-9e1e-`, 1)
		if _, err := vp.ParsePresentation([]byte(tampered), append(verify, vp.WithLegacyDocuments())...); err == nil {
			t.Errorf("%s tampered with WithLegacyDocuments: verified, want refused", name)
		}
	}
}

// A hex proof beside a proof of another kind is not read as an older SDK made
// it: the holder could add such a proof, but the other one shows the
// presentation is not one of those releases'.
func TestVP_LegacyDocumentsLeavesAHexProofBesideAnotherStrict(t *testing.T) {
	var hexVP, rdfcVP map[string]any
	if err := json.Unmarshal([]byte(legacyOwnProofVPs["hex, undefined term"]), &hexVP); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(legacyOwnProofVPs["ecdsa-rdfc-2019 multibase @json"]), &rdfcVP); err != nil {
		t.Fatal(err)
	}
	hexVP["proof"] = []any{hexVP["proof"], rdfcVP["proof"]}
	raw, err := json.Marshal(hexVP)
	if err != nil {
		t.Fatal(err)
	}
	_, err = vp.ParsePresentation(raw, vp.WithVerifyProof(), vp.WithResolver(legacyOwnProofResolver(t)),
		vp.WithProofVerificationMethod(legacyOwnProofHolder+"#key-1"), vp.WithLegacyDocuments())
	if err == nil {
		t.Fatal("verified the hex proof over the lossy form beside a multibase proof, want refused")
	}
}

// Under vp.WithLegacyDocuments a hex proof is checked over the standard form
// first: over processor.LegacyMaxValues values the lossy form refuses, and the
// option must not refuse what Verify accepts without it.
func TestVP_LegacyDocumentsChecksAHexProofOverTheStandardFormFirst(t *testing.T) {
	key, err := gcrypto.HexToECDSA("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]any, processor.LegacyMaxValues)
	for i := range names {
		names[i] = "v"
	}
	doc := map[string]any{
		"@context": []any{"https://www.w3.org/ns/credentials/v2"},
		"type":     []any{"VerifiablePresentation"},
		"holder":   legacyOwnProofHolder,
		"name":     names,
	}
	canonical, err := processor.CanonicalizeDocumentLossless(doc)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := processor.ComputeDigest(canonical)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := gcrypto.Sign(digest, key)
	if err != nil {
		t.Fatal(err)
	}
	doc["proof"] = map[string]any{
		"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofPurpose": "authentication",
		"created": "2025-01-01T00:00:00Z", "verificationMethod": legacyOwnProofHolder + "#key-1",
		"proofValue": hex.EncodeToString(sig),
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	verify := []vp.PresentationOpt{vp.WithVerifyProof(), vp.WithResolver(legacyOwnProofResolver(t))}
	if _, err := vp.ParsePresentation(raw, verify...); err != nil {
		t.Fatalf("without WithLegacyDocuments: %v", err)
	}
	if _, err := vp.ParsePresentation(raw, append(verify, vp.WithLegacyDocuments())...); err != nil {
		t.Fatalf("WithLegacyDocuments: %v", err)
	}
}

// ownProofCountingResolver counts the DIDs it is asked to resolve.
type ownProofCountingResolver struct {
	vmpkg.ResolverProvider
	calls int
}

func (r *ownProofCountingResolver) ResolveDocument(ctx context.Context, did string) (*vmpkg.DIDDocument, error) {
	r.calls++
	return r.ResolverProvider.ResolveDocument(ctx, did)
}

// The old forms run the old processor, so under vp.WithLegacyDocuments they
// run only on a bundled or approved @context: a hex presentation with another
// one is refused before its holder's DID is resolved, and any other old proof
// fails as on the standard form rather than verifying first.
func TestVP_LegacyDocumentsChecksTheContextBeforeTheOldForms(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(legacyOwnProofVPs["hex, undefined term"]), &doc); err != nil {
		t.Fatal(err)
	}
	doc["@context"] = []any{"https://www.w3.org/ns/credentials/v2", map[string]any{"note": "https://example.org/note"}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	resolver := &ownProofCountingResolver{ResolverProvider: legacyOwnProofResolver(t)}
	_, err = vp.ParsePresentation(raw, vp.WithVerifyProof(), vp.WithResolver(resolver), vp.WithLegacyDocuments())
	if !errors.Is(err, vp.ErrUnknownContext) || resolver.calls != 0 {
		t.Fatalf("hex: err = %v after %d resolutions, want ErrUnknownContext before any", err, resolver.calls)
	}

	// The inline context of this one is not approved.
	_, err = vp.ParsePresentation([]byte(legacyOwnProofVPs["ecdsa-rdfc-2019 multibase @json"]),
		vp.WithVerifyProof(), vp.WithResolver(legacyOwnProofResolver(t)), vp.WithLegacyDocuments())
	if err == nil || errors.Is(err, vp.ErrUnknownContext) {
		t.Fatalf("multibase: err = %v, want the standard form's proof failure", err)
	}
}

// As for a credential: a @context below the root of a presentation with an
// old hex proof is held to the bundled and approved ones before any DID is
// resolved, and the .jsonld spellings v1.15.1 bundled verify offline under
// vp.WithLegacyDocuments only.
func TestVP_LegacyDocumentsNestedContextsAndOldSpellings(t *testing.T) {
	processor.SetDocumentLoaderHTTPClient(&http.Client{Transport: refuseNetwork{}})
	t.Cleanup(func() { processor.SetDocumentLoaderHTTPClient(nil) })
	read := func() map[string]any {
		var doc map[string]any
		if err := json.Unmarshal([]byte(legacyOwnProofVPs["hex, undefined term"]), &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}

	nested := read()
	nested["evidence"] = map[string]any{"@context": "https://attacker.example/ctx", "name": "x"}
	raw, err := json.Marshal(nested)
	if err != nil {
		t.Fatal(err)
	}
	resolver := &ownProofCountingResolver{ResolverProvider: legacyOwnProofResolver(t)}
	_, err = vp.ParsePresentation(raw, vp.WithVerifyProof(), vp.WithResolver(resolver), vp.WithLegacyDocuments())
	if !errors.Is(err, vp.ErrUnknownContext) || resolver.calls != 0 {
		t.Fatalf("nested @context: err = %v after %d resolutions, want ErrUnknownContext before any", err, resolver.calls)
	}

	spelled := read()
	spelled["@context"] = []any{"https://www.w3.org/ns/credentials/v2.jsonld"}
	if raw, err = json.Marshal(spelled); err != nil {
		t.Fatal(err)
	}
	verify := []vp.PresentationOpt{vp.WithVerifyProof(), vp.WithResolver(legacyOwnProofResolver(t))}
	if _, err := vp.ParsePresentation(raw, append(verify, vp.WithLegacyDocuments())...); err != nil {
		t.Errorf("v2.jsonld, WithLegacyDocuments: %v", err)
	}
	if _, err := vp.ParsePresentation(raw, verify...); err == nil {
		t.Error("v2.jsonld, without WithLegacyDocuments: verified, want it refused")
	}
}

type refuseNetwork struct{}

func (refuseNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, errors.New("network access is forbidden: " + r.URL.String())
}

// legacyHexVPWith returns the hex presentation of legacyOwnProofVPs with one
// member replaced; the gate refuses it before the signature is checked.
func legacyHexVPWith(t *testing.T, member string, value any) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(legacyOwnProofVPs["hex, undefined term"]), &doc); err != nil {
		t.Fatal(err)
	}
	doc[member] = value
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A gate refusal names the option that approves the refused @context: while
// the carried credentials are verified a node under /verifiableCredential is
// approved through vc.WithKnownContexts, so the hint names both lists, and
// only vp.WithKnownContexts otherwise.
func TestVP_LegacyDocumentsGateRefusalNamesTheOption(t *testing.T) {
	raw := legacyHexVPWith(t, "holder", map[string]any{"id": legacyOwnProofHolder, "@context": "https://attacker.example/ctx"})
	pres, err := vp.ParsePresentation(raw)
	if err != nil {
		t.Fatal(err)
	}
	verify := []vp.PresentationOpt{vp.WithResolver(legacyOwnProofResolver(t)), vp.WithLegacyDocuments()}

	err = pres.Verify(verify...)
	if !errors.Is(err, vp.ErrUnknownContext) || !strings.Contains(err.Error(), "vp.WithKnownContexts") ||
		!strings.Contains(err.Error(), "for one under /verifiableCredential, to vc.WithKnownContexts through vp.WithVCValidation") {
		t.Errorf("carried verified: err = %v, want ErrUnknownContext naming vp.WithKnownContexts and vc.WithKnownContexts through vp.WithVCValidation", err)
	}

	err = pres.Verify(append(verify, vp.WithSkipVCValidation())...)
	if !errors.Is(err, vp.ErrUnknownContext) || !strings.Contains(err.Error(), "vp.WithKnownContexts") ||
		strings.Contains(err.Error(), "vc.WithKnownContexts") {
		t.Errorf("carried not verified: err = %v, want ErrUnknownContext naming vp.WithKnownContexts only", err)
	}
}

// An approved value JSON cannot encode is the caller's error, not a refused
// @context, so it gets no hint to approve one.
func TestVP_LegacyDocumentsGateBadApprovedValueGetsNoHint(t *testing.T) {
	raw := legacyHexVPWith(t, "evidence", map[string]any{"@context": "https://attacker.example/ctx", "name": "x"})
	pres, err := vp.ParsePresentation(raw)
	if err != nil {
		t.Fatal(err)
	}
	err = pres.Verify(vp.WithResolver(legacyOwnProofResolver(t)), vp.WithLegacyDocuments(), vp.WithKnownContexts(func() {}))
	if err == nil || errors.Is(err, vp.ErrUnknownContext) || !strings.Contains(err.Error(), "approved context: json: unsupported type") ||
		strings.Contains(err.Error(), "if you trust what it defines") {
		t.Fatalf("err = %v, want an approved-context error with no hint", err)
	}
}

// A nested @context that approving cannot help, empty or with an entry that
// is not a context, is refused with no hint to approve it, whether or not the
// carried credentials are verified.
func TestVP_LegacyDocumentsGateRefusalWithNothingToApproveGetsNoHint(t *testing.T) {
	for _, tc := range []struct {
		ctx  any
		want error
	}{
		{[]any{}, vp.ErrEmptyContext},
		{[]any{"https://www.w3.org/ns/credentials/v2", 42}, vp.ErrInvalidContextEntry},
	} {
		raw := legacyHexVPWith(t, "holder", map[string]any{"id": legacyOwnProofHolder, "@context": tc.ctx})
		pres, err := vp.ParsePresentation(raw)
		if err != nil {
			t.Fatal(err)
		}
		verify := []vp.PresentationOpt{vp.WithResolver(legacyOwnProofResolver(t)), vp.WithLegacyDocuments()}
		for name, opts := range map[string][]vp.PresentationOpt{
			"carried verified":     verify,
			"carried not verified": append(append([]vp.PresentationOpt{}, verify...), vp.WithSkipVCValidation()),
		} {
			err = pres.Verify(opts...)
			if !errors.Is(err, tc.want) || !errors.Is(err, vp.ErrUnknownContext) || strings.Contains(err.Error(), "if you trust what it defines") {
				t.Errorf("%v, %s: err = %v, want %v with no hint", tc.ctx, name, err, tc.want)
			}
		}
	}
}

// vp.WithVCValidation(nil) under WithLegacyDocuments is refused or ignored
// like any nil option, not a panic.
func TestVP_LegacyDocumentsNilVCOptionDoesNotPanic(t *testing.T) {
	raw := legacyHexVPWith(t, "holder", map[string]any{"id": legacyOwnProofHolder})
	pres, err := vp.ParsePresentation(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic: %v", r)
		}
	}()
	got := pres.Verify(vp.WithResolver(legacyOwnProofResolver(t)), vp.WithLegacyDocuments(), vp.WithVCValidation(nil))
	want := pres.Verify(vp.WithResolver(legacyOwnProofResolver(t)), vp.WithLegacyDocuments(), vp.WithVCValidation())
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("with a nil option: err = %v, want as without it: %v", got, want)
	}
}
