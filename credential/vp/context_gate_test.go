package vp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	gcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

const (
	gateAttackerCtx = "https://attacker.example/ctx"
	gateIssuer      = "did:example:gate-issuer"
	gateHolder      = "did:example:gate-holder"
)

// gateTransport records every request a @context causes. It serves
// envelopeContext and refuses any other URL.
type gateTransport struct{ urls []string }

func (g *gateTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	g.urls = append(g.urls, r.URL.String())
	if r.URL.String() != envelopeContext {
		return nil, fmt.Errorf("network access is forbidden: %s", r.URL)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/ld+json"}},
		Body: io.NopCloser(strings.NewReader(`{"@context":{"issuerTerm":"https://issuer-ctx.example/issuerTerm"}}`)), Request: r}, nil
}

func recordContextRequests(t *testing.T) *gateTransport {
	t.Helper()
	g := &gateTransport{}
	processor.SetDocumentLoaderHTTPClient(&http.Client{Transport: g})
	t.Cleanup(func() { processor.SetDocumentLoaderHTTPClient(nil) })
	return g
}

func parseAndVerify(t *testing.T, raw []byte, opts ...vp.PresentationOpt) error {
	t.Helper()
	pres, err := vp.ParseJSONPresentation(raw)
	if err != nil {
		t.Fatal(err)
	}
	return pres.Verify(opts...)
}

// Anyone can write a presentation with a signature that was never one. An
// unapproved @context anywhere in it, the credentials it carries included, is
// refused before the holder's DID is resolved or a context requested (VC Data
// Integrity 1.0 §4.6, #240), whichever checks of the credentials were asked
// for.
func TestVerifyPresentation_RefusesAnUnapprovedContextBeforeActingOnIt(t *testing.T) {
	raw, _ := signTestPresentation(t)
	foreign := map[string]interface{}{"@context": gateAttackerCtx, "id": "urn:x"}
	carried := func(doc map[string]interface{}) map[string]interface{} {
		return doc["verifiableCredential"].([]interface{})[0].(map[string]interface{})
	}
	keys, prov := joseVPFixture(t, envelopeDID)
	enveloped := signedJSONVP(t, keys, prov, envelopedVPContents(signedJOSECredential(t, keys, prov, "urn:uuid:gate-envelope")))
	envelopeID := carried(enveloped)["id"]
	places := map[string]func(doc map[string]interface{}){
		"root": func(doc map[string]interface{}) {
			doc["@context"] = append(doc["@context"].([]interface{}), gateAttackerCtx)
		},
		"body":              func(doc map[string]interface{}) { doc["evidence"] = foreign },
		"root proof":        func(doc map[string]interface{}) { doc["proof"].(map[string]interface{})["@context"] = gateAttackerCtx },
		"root proof member": func(doc map[string]interface{}) { doc["proof"].(map[string]interface{})["@included"] = foreign },
		"credential root": func(doc map[string]interface{}) {
			c := carried(doc)
			c["@context"] = append(c["@context"].([]interface{}), gateAttackerCtx)
		},
		"credential body": func(doc map[string]interface{}) { carried(doc)["evidence"] = foreign },
		"credential proof": func(doc map[string]interface{}) {
			carried(doc)["proof"] = map[string]interface{}{"@context": gateAttackerCtx}
		},
		"credential proof member": func(doc map[string]interface{}) { carried(doc)["proof"] = map[string]interface{}{"@included": foreign} },
		"envelope": func(doc map[string]interface{}) {
			doc["verifiableCredential"] = []interface{}{map[string]interface{}{
				"@context": []interface{}{credentialsV2, gateAttackerCtx}, "type": "EnvelopedVerifiableCredential", "id": envelopeID}}
		},
	}
	for place, edit := range places {
		for mode, extra := range map[string][]vp.PresentationOpt{
			"default":             nil,
			"credentials checked": {vp.WithVCValidation()},
			"credentials skipped": {vp.WithSkipVCValidation()},
			"legacy":              {vp.WithLegacyDocuments()},
		} {
			t.Run(place+"/"+mode, func(t *testing.T) {
				var doc map[string]interface{}
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatal(err)
				}
				doc["proof"].(map[string]interface{})["proofValue"] = "zGarbage"
				edit(doc)
				requests := recordContextRequests(t)
				resolver := &ownProofCountingResolver{ResolverProvider: vmpkg.NewStaticResolver()}
				err := parseAndVerify(t, mustMarshal(t, doc), append(extra, vp.WithResolver(resolver))...)
				if !errors.Is(err, vp.ErrUnknownContext) || !strings.Contains(err.Error(), "vp.WithKnownContexts") {
					t.Errorf("err = %v, want ErrUnknownContext that names vp.WithKnownContexts", err)
				}
				if resolver.calls != 0 || len(requests.urls) != 0 {
					t.Errorf("%d DIDs resolved, contexts requested %q, want none", resolver.calls, requests.urls)
				}
			})
		}
	}
}

// presentationOverServedContext signs a presentation carrying a credential
// whose issuer uses envelopeContext.
func presentationOverServedContext(t *testing.T) (raw []byte, issuerKeys, holderKeys vmpkg.ResolverProvider) {
	t.Helper()
	issuerKeys, issuerProv := joseVPFixture(t, gateIssuer)
	holderKeys, holderProv := joseVPFixture(t, gateHolder)
	contents := joseVPCredentialContents(gateIssuer)
	contents.Context = []interface{}{credentialsV2, envelopeContext}
	cred, err := vc.NewJSONCredential(contents)
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(issuerProv, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(issuerKeys)); err != nil {
		t.Fatal(err)
	}
	return mustMarshal(t, signedJSONVP(t, holderKeys, holderProv, vp.PresentationContents{
		Context: []interface{}{credentialsV2}, Types: []string{"VerifiablePresentation"}, Holder: gateHolder,
		VerifiableCredentials: []vc.Credential{cred},
	})), issuerKeys, holderKeys
}

// The contexts approved for credentials approve them in the presentation's own
// check too, while the credentials are verified; when they are not, nothing
// stands behind that list and the presentation's list decides alone.
func TestVerifyPresentation_ACarriedContextIsApprovedThroughTheCredentialList(t *testing.T) {
	recordContextRequests(t)
	raw, issuerKeys, holderKeys := presentationOverServedContext(t)
	ctx := []interface{}{credentialsV2, envelopeContext}
	resolver := vp.WithResolver(holderKeys)
	issuer := vc.WithResolver(issuerKeys)

	if err := parseAndVerify(t, raw, resolver, vp.WithVCValidation(issuer, vc.WithKnownContexts(ctx))); err != nil {
		t.Errorf("approved for credentials: %v", err)
	}
	err := parseAndVerify(t, raw, resolver, vp.WithVCValidation(issuer))
	if !errors.Is(err, vc.ErrUnknownContext) || !strings.Contains(err.Error(), "vc.WithKnownContexts") {
		t.Errorf("approved nowhere: err = %v, want ErrUnknownContext that names vc.WithKnownContexts", err)
	}
	if err := parseAndVerify(t, raw, resolver, vp.WithSkipVCValidation()); !errors.Is(err, vp.ErrUnknownContext) {
		t.Errorf("credentials not verified, approved nowhere: err = %v, want ErrUnknownContext", err)
	}
	if err := parseAndVerify(t, raw, resolver, vp.WithSkipVCValidation(), vp.WithKnownContexts(ctx)); err != nil {
		t.Errorf("credentials not verified, approved for the presentation: %v", err)
	}
	if err := parseAndVerify(t, raw, resolver, vp.WithVCValidation(vc.WithKnownContexts(ctx)), vp.WithSkipVCValidation()); !errors.Is(err, vp.ErrUnknownContext) {
		t.Errorf("credentials not verified, approved for credentials: err = %v, want ErrUnknownContext", err)
	}
}

// A carried credential is held to the vc list by its own Verify, its proof's
// @context included, so approving that value for the presentation is enough
// only when the credentials are not verified.
func TestVerifyPresentation_ACarriedProofsContextNeedsTheCredentialList(t *testing.T) {
	recordContextRequests(t)
	issuerKeys, issuerProv := joseVPFixture(t, gateIssuer)
	holderKeys, holderProv := joseVPFixture(t, gateHolder)
	cred, err := vc.NewJSONCredential(joseVPCredentialContents(gateIssuer))
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(issuerProv, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(issuerKeys)); err != nil {
		t.Fatal(err)
	}
	contents, err := cred.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(contents, &doc); err != nil {
		t.Fatal(err)
	}
	doc["proof"].(map[string]interface{})["@context"] = envelopeContext
	edited, err := vc.ParseCredential(mustMarshal(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	raw := mustMarshal(t, signedJSONVP(t, holderKeys, holderProv, vp.PresentationContents{
		Context: []interface{}{credentialsV2}, Types: []string{"VerifiablePresentation"}, Holder: gateHolder,
		VerifiableCredentials: []vc.Credential{edited},
	}))
	issuer, ofVP := vc.WithResolver(issuerKeys), vp.WithKnownContexts(envelopeContext)
	for name, tc := range map[string]struct {
		opts []vp.PresentationOpt
		want error
	}{
		"verified, vc list": {[]vp.PresentationOpt{vp.WithVCValidation(issuer, vc.WithKnownContexts(envelopeContext))}, nil},
		"verified, vp list": {[]vp.PresentationOpt{vp.WithVCValidation(issuer), ofVP}, vc.ErrUnknownContext},
		"skipped, vp list":  {[]vp.PresentationOpt{vp.WithSkipVCValidation(), ofVP}, nil},
		"skipped, no list":  {[]vp.PresentationOpt{vp.WithSkipVCValidation()}, vp.ErrUnknownContext},
	} {
		if err := parseAndVerify(t, raw, append(tc.opts, vp.WithResolver(holderKeys))...); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

// No @context, null and an empty array are not something a verifier can
// approve; {} is an unapproved value like any other.
func TestVerifyPresentation_AnEmptyRootContext(t *testing.T) {
	raw, opts := signTestPresentation(t)
	for name, tc := range map[string]struct {
		edit  func(doc map[string]interface{})
		empty bool
	}{
		"null":   {func(doc map[string]interface{}) { doc["@context"] = nil }, true},
		"[]":     {func(doc map[string]interface{}) { doc["@context"] = []interface{}{} }, true},
		"absent": {func(doc map[string]interface{}) { delete(doc, "@context") }, true},
		"{}":     {func(doc map[string]interface{}) { doc["@context"] = map[string]interface{}{} }, false},
	} {
		var doc map[string]interface{}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		tc.edit(doc)
		pres, err := vp.ParseJSONPresentation(mustMarshal(t, doc))
		if err == nil {
			err = pres.Verify(opts...)
		}
		if !errors.Is(err, vp.ErrUnknownContext) || errors.Is(err, vp.ErrEmptyContext) != tc.empty {
			t.Errorf("%s: err = %v, want ErrUnknownContext, ErrEmptyContext = %v", name, err, tc.empty)
		}
	}
}

// A JwtProof2020 credential alone passes no context validation, since its JWT
// signs @context by name. Carried under a proof over the RDF, its @context
// says what that proof covers, so it needs approval there.
func TestVerifyPresentation_ACarriedJwtProof2020ContextNeedsApproval(t *testing.T) {
	requests := recordContextRequests(t)
	key, err := gcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	issuerKeys := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(gateIssuer,
		vmpkg.NewSecp256k1VM(gateIssuer, "key-1", hex.EncodeToString(gcrypto.CompressPubkey(&key.PublicKey)))))
	ctx := []interface{}{"https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/examples/v2", map[string]interface{}{"grade": "https://uni.example/grade"}}
	body := map[string]interface{}{
		"@context": ctx, "type": []interface{}{"VerifiableCredential"}, "issuer": gateIssuer,
		"issuanceDate": "2024-01-01T00:00:00Z", "credentialSubject": map[string]interface{}{"id": "did:example:subject", "grade": "A"},
	}
	encode := func(v interface{}) string { return base64.RawURLEncoding.EncodeToString(mustMarshal(t, v)) }
	input := encode(map[string]interface{}{"alg": "ES256K", "typ": "JWT", "kid": gateIssuer + "#key-1"}) + "." +
		encode(map[string]interface{}{"iss": gateIssuer, "vc": body, "iat": 1704067200})
	digest := sha256.Sum256([]byte(input))
	sig, err := gcrypto.Sign(digest[:], key)
	if err != nil {
		t.Fatal(err)
	}
	body["proof"] = map[string]interface{}{"type": "JwtProof2020", "jwt": input + "." + base64.RawURLEncoding.EncodeToString(sig[:64])}
	cred, err := vc.ParseCredential(mustMarshal(t, body), vc.WithVerifyProof(), vc.WithResolver(issuerKeys))
	if err != nil {
		t.Fatalf("the credential alone: %v", err)
	}
	holderKeys, holderProv := joseVPFixture(t, gateHolder)
	raw := mustMarshal(t, signedJSONVP(t, holderKeys, holderProv, vp.PresentationContents{
		Context: []interface{}{"https://www.w3.org/2018/credentials/v1"}, Types: []string{"VerifiablePresentation"},
		Holder: gateHolder, VerifiableCredentials: []vc.Credential{cred},
	}))
	resolver, issuer := vp.WithResolver(holderKeys), vc.WithResolver(issuerKeys)
	if err := parseAndVerify(t, raw, resolver, vp.WithVCValidation(issuer)); !errors.Is(err, vp.ErrUnknownContext) {
		t.Errorf("approved nowhere: err = %v, want ErrUnknownContext", err)
	}
	if err := parseAndVerify(t, raw, resolver, vp.WithVCValidation(issuer, vc.WithKnownContexts(ctx))); err != nil {
		t.Errorf("approved for credentials: %v", err)
	}
	if len(requests.urls) != 0 {
		t.Errorf("contexts requested: %q", requests.urls)
	}
}
