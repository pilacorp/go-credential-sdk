package vp_test

import (
	"context"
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

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

// #218: a JSON presentation carries a vc+jwt, vc+sd-jwt or vc+cose credential
// as a VCDM 2.0 §4.13 EnvelopedVerifiableCredential, so its Data Integrity
// proof covers the credential.

const envelopeDID = "did:example:json-vp-enveloped"

func signedJOSECredential(t *testing.T, resolver vmpkg.ResolverProvider, prov signer.SignerProvider,
	id string, opts ...vc.CredentialOpt) *vc.JOSECredential {
	t.Helper()
	contents := joseVPCredentialContents(envelopeDID)
	contents.ID = id
	contents.Subject = []vc.Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{"name": "Alice"}}}
	cred, err := vc.NewJOSECredential(contents,
		append([]vc.CredentialOpt{vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver)}, opts...)...)
	if err != nil {
		t.Fatalf("new jose cred: %v", err)
	}
	if err := cred.AddProofByProvider(prov, vc.WithResolver(resolver)); err != nil {
		t.Fatalf("sign jose cred: %v", err)
	}
	return cred
}

func envelopedVPContents(creds ...vc.Credential) vp.PresentationContents {
	return vp.PresentationContents{
		Context:               []interface{}{"https://www.w3.org/ns/credentials/v2"},
		ID:                    "urn:uuid:json-vp-enveloped",
		Types:                 []string{"VerifiablePresentation"},
		Holder:                envelopeDID,
		VerifiableCredentials: creds,
	}
}

// signedJSONVP builds and signs a JSON presentation and returns its JSON form.
func signedJSONVP(t *testing.T, resolver vmpkg.ResolverProvider, prov signer.SignerProvider,
	contents vp.PresentationContents) map[string]interface{} {
	t.Helper()
	pres, err := vp.NewJSONPresentation(contents)
	if err != nil {
		t.Fatalf("NewJSONPresentation: %v", err)
	}
	if err := pres.AddProofByProvider(prov, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver)); err != nil {
		t.Fatalf("sign VP: %v", err)
	}
	serialized, err := pres.Serialize()
	if err != nil {
		t.Fatalf("serialize VP: %v", err)
	}
	raw, err := json.Marshal(serialized)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func mustMarshal(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestJSONPresentation_EnvelopesJOSECredentials(t *testing.T) {
	resolver, prov := joseVPFixture(t, envelopeDID)
	for _, tc := range []struct {
		name      string
		opts      []vc.CredentialOpt
		mediaType string
	}{
		{name: "vc+jwt", mediaType: "vc+jwt"},
		{name: "vc+sd-jwt", opts: []vc.CredentialOpt{vc.WithSDSelectivePaths([]string{"credentialSubject.name"})},
			mediaType: "vc+sd-jwt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cred := signedJOSECredential(t, resolver, prov, "urn:uuid:enveloped-"+tc.name, tc.opts...)
			token, err := cred.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			doc := signedJSONVP(t, resolver, prov, envelopedVPContents(cred))

			list, ok := doc["verifiableCredential"].([]interface{})
			if !ok || len(list) != 1 {
				t.Fatalf("verifiableCredential = %v, want one entry", doc["verifiableCredential"])
			}
			envelope, ok := list[0].(map[string]interface{})
			if !ok {
				t.Fatalf("verifiableCredential[0] is %T, want an object", list[0])
			}
			if got, want := envelope["id"], "data:application/"+tc.mediaType+","+token.(string); got != want {
				t.Fatalf("envelope id = %v, want %v", got, want)
			}
			if !strings.Contains(string(mustMarshal(t, envelope["type"])), vc.TypeEnvelopedVC) {
				t.Fatalf("envelope type = %v, want %s", envelope["type"], vc.TypeEnvelopedVC)
			}
			if envelope["@context"] == nil {
				t.Fatal("envelope has no @context")
			}

			// The presentation's proof verifies, and so does the enclosed
			// credential, through the parser its media type names.
			if _, err := vp.ParsePresentation(mustMarshal(t, doc), vp.WithResolver(resolver), vp.WithVerifyProof(),
				vp.WithVCValidation(vc.WithResolver(resolver))); err != nil {
				t.Fatalf("parse and verify: %v", err)
			}
		})
	}
}

func signedCOSECredential(t *testing.T, resolver vmpkg.ResolverProvider, prov signer.SignerProvider, id string) *vc.COSECredential {
	t.Helper()
	contents := joseVPCredentialContents(envelopeDID)
	contents.ID = id
	cred, err := vc.NewCOSECredential(contents, vc.WithVerificationMethodKey("key-1"), vc.WithResolver(resolver))
	if err != nil {
		t.Fatalf("new cose cred: %v", err)
	}
	if err := cred.AddProofByProvider(prov); err != nil {
		t.Fatalf("sign cose cred: %v", err)
	}
	return cred
}

// A vc+cose credential goes in a JSON presentation as the envelope a vp+cose
// carries, data:application/vc+cose;base64,<COSE_Sign1>, and is read back and
// verified through it.
func TestJSONPresentation_EnvelopesCOSECredential(t *testing.T) {
	resolver, prov := joseVPFixture(t, envelopeDID)
	cred := signedCOSECredential(t, resolver, prov, "urn:uuid:enveloped-cose")
	msg, err := cred.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	doc := signedJSONVP(t, resolver, prov, envelopedVPContents(cred))

	list, ok := doc["verifiableCredential"].([]interface{})
	if !ok || len(list) != 1 {
		t.Fatalf("verifiableCredential = %v, want one entry", doc["verifiableCredential"])
	}
	envelope, ok := list[0].(map[string]interface{})
	if !ok {
		t.Fatalf("verifiableCredential[0] is %T, want an object", list[0])
	}
	if got, want := envelope["id"], "data:application/vc+cose;base64,"+base64.StdEncoding.EncodeToString(msg.([]byte)); got != want {
		t.Fatalf("envelope id = %v, want %v", got, want)
	}
	if _, err := vp.ParsePresentation(mustMarshal(t, doc), vp.WithResolver(resolver), vp.WithVerifyProof(),
		vp.WithVCValidation(vc.WithResolver(resolver))); err != nil {
		t.Fatalf("parse and verify: %v", err)
	}
}

// Signing holds the envelopes to the v2-first @context as building and
// reading do: a presentation built under v2 whose @context the caller then
// changed through ExtractField, which hands out the live value, is not signed.
func TestJSONPresentation_SigningAnEnvelopeNeedsV2First(t *testing.T) {
	resolver, prov := joseVPFixture(t, envelopeDID)
	for name, cred := range map[string]vc.Credential{
		"vc+jwt":  signedJOSECredential(t, resolver, prov, "urn:uuid:sign-v2-first-jwt"),
		"vc+cose": signedCOSECredential(t, resolver, prov, "urn:uuid:sign-v2-first-cose"),
	} {
		t.Run(name, func(t *testing.T) {
			pres, err := vp.NewJSONPresentation(envelopedVPContents(cred))
			if err != nil {
				t.Fatalf("NewJSONPresentation: %v", err)
			}
			pres.ExtractField("@context").([]interface{})[0] = "https://www.w3.org/2018/credentials/v1"

			if _, err := pres.GetSigningInput(); !errors.Is(err, vp.ErrCredentialNotCarried) {
				t.Fatalf("GetSigningInput err = %v, want ErrCredentialNotCarried", err)
			}
			err = pres.AddProofByProvider(prov, vp.WithVerificationMethodKey("key-1"), vp.WithResolver(resolver))
			if !errors.Is(err, vp.ErrCredentialNotCarried) {
				t.Fatalf("AddProofByProvider err = %v, want ErrCredentialNotCarried", err)
			}
			if err := pres.AddCustomProof(&dto.Proof{Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019", ProofValue: "z1"}); !errors.Is(err, vp.ErrCredentialNotCarried) {
				t.Fatalf("AddCustomProof err = %v, want ErrCredentialNotCarried", err)
			}
		})
	}
}

// The proof covers the envelope: putting another valid credential from the
// same issuer in its place breaks the presentation's signature.
func TestJSONPresentation_ProofCoversTheEnvelope(t *testing.T) {
	resolver, prov := joseVPFixture(t, envelopeDID)
	doc := signedJSONVP(t, resolver, prov, envelopedVPContents(
		signedJOSECredential(t, resolver, prov, "urn:uuid:enveloped-original")))

	other, err := signedJOSECredential(t, resolver, prov, "urn:uuid:enveloped-swapped").Serialize()
	if err != nil {
		t.Fatal(err)
	}
	envelope := doc["verifiableCredential"].([]interface{})[0].(map[string]interface{})
	envelope["id"] = "data:application/vc+jwt," + other.(string)

	if _, err := vp.ParsePresentation(mustMarshal(t, doc), vp.WithResolver(resolver), vp.WithVerifyProof()); err == nil {
		t.Fatal("a presentation whose envelope was swapped still verified")
	}
}

// EnvelopedVerifiableCredential is a VCDM 2.0 term. Under a v1 @context JSON-LD
// does not define it, so the proof could not cover the envelope.
func TestJSONPresentation_EnvelopeNeedsV2Context(t *testing.T) {
	resolver, prov := joseVPFixture(t, envelopeDID)
	cred := signedJOSECredential(t, resolver, prov, "urn:uuid:enveloped-v1")
	for name, context := range map[string][]interface{}{
		"v1": {"https://www.w3.org/2018/credentials/v1"},
		// v2 present but not first: the rule is "starts with", as for vp+jwt.
		"v2 second": {map[string]interface{}{"ex": "https://example.org/"}, "https://www.w3.org/ns/credentials/v2"},
	} {
		t.Run(name, func(t *testing.T) {
			contents := envelopedVPContents(cred)
			contents.Context = context
			_, err := vp.NewJSONPresentation(contents)
			if !errors.Is(err, vp.ErrCredentialNotCarried) || !strings.Contains(err.Error(), "credentials/v2") {
				t.Fatalf("err = %v, want ErrCredentialNotCarried naming the v2 context", err)
			}
		})
	}
}

// countingResolver counts the documents asked for, by DID.
type countingResolver struct {
	vmpkg.ResolverProvider
	asked map[string]int
}

func (c *countingResolver) ResolveDocument(ctx context.Context, did string) (*vmpkg.DIDDocument, error) {
	c.asked[did]++
	return c.ResolverProvider.ResolveDocument(ctx, did)
}

// Verifying N credentials from one issuer resolved that issuer N times, a
// network request each with an HTTP resolver. The
// presentation's resolver now answers each DID once per verification; the
// holder's proof is checked separately, once.
func TestJSONPresentation_ResolvesAnIssuerOncePerVerification(t *testing.T) {
	resolver, prov := joseVPFixture(t, envelopeDID)
	doc := signedJSONVP(t, resolver, prov, envelopedVPContents(
		signedJOSECredential(t, resolver, prov, "urn:uuid:once-1"),
		signedJOSECredential(t, resolver, prov, "urn:uuid:once-2"),
		signedJOSECredential(t, resolver, prov, "urn:uuid:once-3"),
	))

	counting := &countingResolver{ResolverProvider: resolver, asked: map[string]int{}}
	if _, err := vp.ParsePresentation(mustMarshal(t, doc), vp.WithResolver(counting), vp.WithVerifyProof(),
		vp.WithVCValidation()); err != nil {
		t.Fatal(err)
	}
	if got := counting.asked[envelopeDID]; got != 2 {
		t.Fatalf("resolved %s %d times for a holder proof and 3 credentials, want 2", envelopeDID, got)
	}

	// The resolver a caller passes for the credentials, as the README shows,
	// is the one the credentials use, and it is asked once too: wrapping only
	// the presentation's resolver left it asked 3 times. The
	// holder's proof uses the presentation's resolver, which
	// may be another one, so it is not shared with the credentials.
	forCredentials := &countingResolver{ResolverProvider: resolver, asked: map[string]int{}}
	if _, err := vp.ParsePresentation(mustMarshal(t, doc), vp.WithResolver(resolver), vp.WithVerifyProof(),
		vp.WithVCValidation(vc.WithResolver(forCredentials))); err != nil {
		t.Fatal(err)
	}
	if got := forCredentials.asked[envelopeDID]; got != 1 {
		t.Fatalf("the caller's credential resolver was asked %d times for 3 credentials, want 1", got)
	}
}

// The envelope's @context must include the v2 context, not start with it.
func TestJSONPresentation_EnvelopeContextIncludesV2(t *testing.T) {
	resolver, prov := joseVPFixture(t, envelopeDID)
	token, err := signedJOSECredential(t, resolver, prov, "urn:uuid:enveloped-ctx-order").Serialize()
	if err != nil {
		t.Fatal(err)
	}

	envelope := map[string]interface{}{
		"@context": []interface{}{"https://example.org/ctx", "https://www.w3.org/ns/credentials/v2"},
		"type":     "EnvelopedVerifiableCredential",
		"id":       "data:application/vc+jwt," + token.(string),
	}
	doc := map[string]interface{}{
		"@context":             []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":                 []interface{}{"VerifiablePresentation"},
		"holder":               envelopeDID,
		"verifiableCredential": []interface{}{envelope},
	}
	_, err = vp.ParseJSONPresentation(mustMarshal(t, doc), vp.WithResolver(resolver),
		vp.WithVCValidation(vc.WithResolver(resolver)))
	if err != nil {
		t.Fatalf("a valid envelope @context was refused: %v", err)
	}
}

// An empty token in the data: URL is a clear error, not a confusing parse failure.
func TestJSONPresentation_EnvelopeEmptyToken(t *testing.T) {
	resolver, _ := joseVPFixture(t, envelopeDID)
	envelope := map[string]interface{}{
		"@context": "https://www.w3.org/ns/credentials/v2",
		"type":     "EnvelopedVerifiableCredential",
		"id":       "data:application/vc+jwt,",
	}
	doc := map[string]interface{}{
		"@context":             []interface{}{"https://www.w3.org/ns/credentials/v2"},
		"type":                 []interface{}{"VerifiablePresentation"},
		"holder":               envelopeDID,
		"verifiableCredential": []interface{}{envelope},
	}
	_, err := vp.ParseJSONPresentation(mustMarshal(t, doc), vp.WithResolver(resolver),
		vp.WithVCValidation(vc.WithResolver(resolver)))
	if err == nil || !strings.Contains(err.Error(), "no token") {
		t.Fatalf("err = %v, want one mentioning empty/no token", err)
	}
}

// VCDM 2.0 §4.13 MUSTs, checked when the enclosed credentials are verified.
func TestJSONPresentation_EnvelopeMUSTs(t *testing.T) {
	resolver, prov := joseVPFixture(t, envelopeDID)
	token, err := signedJOSECredential(t, resolver, prov, "urn:uuid:enveloped-musts").Serialize()
	if err != nil {
		t.Fatal(err)
	}
	good := func() map[string]interface{} {
		return map[string]interface{}{
			"@context": "https://www.w3.org/ns/credentials/v2",
			"type":     "EnvelopedVerifiableCredential",
			"id":       "data:application/vc+jwt," + token.(string),
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(map[string]interface{})
		wants  string
	}{
		{name: "well formed", mutate: func(map[string]interface{}) {}},
		// The scheme and media type are case-insensitive (RFC 3986, RFC 2045):
		// a spelling the check accepts must also be one the parser opens.
		{name: "media type in another case", mutate: func(e map[string]interface{}) {
			e["id"] = "DATA:Application/VC+JWT," + token.(string)
		}},
		{name: "no @context", mutate: func(e map[string]interface{}) { delete(e, "@context") }, wants: "@context"},
		{name: "v1 @context", mutate: func(e map[string]interface{}) {
			e["@context"] = "https://www.w3.org/2018/credentials/v1"
		}, wants: "@context"},
		{name: "id not a data: URL", mutate: func(e map[string]interface{}) {
			e["id"] = "https://example.com/credential"
		}, wants: "data: URL"},
		{name: "unknown media type", mutate: func(e map[string]interface{}) {
			e["id"] = "data:application/jwt," + token.(string)
		}, wants: "data: URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			envelope := good()
			tc.mutate(envelope)
			doc := map[string]interface{}{
				"@context":             []interface{}{"https://www.w3.org/ns/credentials/v2"},
				"type":                 []interface{}{"VerifiablePresentation"},
				"holder":               envelopeDID,
				"verifiableCredential": []interface{}{envelope},
			}
			_, err := vp.ParseJSONPresentation(mustMarshal(t, doc), vp.WithResolver(resolver),
				vp.WithVCValidation(vc.WithResolver(resolver)))
			if tc.wants == "" {
				if err != nil {
					t.Fatalf("a well-formed envelope was refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wants) {
				t.Fatalf("err = %v, want one mentioning %q", err, tc.wants)
			}
		})
	}
}

// The v2-first rule held only at build: a presentation NewJSONPresentation
// refuses was read, signed and verified when it came from elsewhere. Reading
// it is refused too, as vp+jwt refuses it.
func TestJSONPresentation_ReadingAnEnvelopeNeedsV2First(t *testing.T) {
	resolver, prov := joseVPFixture(t, envelopeDID)
	token, err := signedJOSECredential(t, resolver, prov, "urn:uuid:read-v2-first").Serialize()
	if err != nil {
		t.Fatal(err)
	}
	envelope := map[string]interface{}{
		"@context": "https://www.w3.org/ns/credentials/v2",
		"type":     "EnvelopedVerifiableCredential",
		"id":       "data:application/vc+jwt," + token.(string),
	}
	for name, context := range map[string]interface{}{
		"v2 second": []interface{}{map[string]interface{}{"ex": "https://example.org/"}, "https://www.w3.org/ns/credentials/v2"},
		"v1":        "https://www.w3.org/2018/credentials/v1",
	} {
		t.Run(name, func(t *testing.T) {
			doc := map[string]interface{}{
				"@context":             context,
				"type":                 []interface{}{"VerifiablePresentation"},
				"holder":               envelopeDID,
				"verifiableCredential": []interface{}{envelope},
			}
			_, err := vp.ParseJSONPresentation(mustMarshal(t, doc), vp.WithResolver(resolver))
			if !errors.Is(err, vp.ErrCredentialNotCarried) {
				t.Fatalf("err = %v, want ErrCredentialNotCarried", err)
			}
		})
	}
}

// stringCredential is a caller's own vc.Credential that serializes to a token
// string: neither a JSON credential nor one the SDK knows to envelope.
type stringCredential struct{ vc.Credential }

func (stringCredential) Serialize() (interface{}, error) { return "a.b.c", nil }

// A string under verifiableCredential is still refused at build (spec E5),
// for a credential type the SDK does not envelope.
func TestJSONPresentation_RefusesAStringCredentialAtBuild(t *testing.T) {
	_, err := vp.NewJSONPresentation(envelopedVPContents(stringCredential{}))
	if !errors.Is(err, vp.ErrCredentialNotCarried) || !strings.Contains(err.Error(), "not an object") {
		t.Fatalf("err = %v, want ErrCredentialNotCarried saying it is not an object", err)
	}
}

// envelopeCredential is a caller's own vc.Credential that serializes to an
// enveloped credential object: the SDK does not envelope it, so only the
// presentation-wide check sees it.
type envelopeCredential struct{ vc.Credential }

func (envelopeCredential) Serialize() (interface{}, error) {
	return map[string]interface{}{
		"@context": "https://www.w3.org/ns/credentials/v2",
		"type":     "EnvelopedVerifiableCredential",
		"id":       "data:application/vc+jwt,eyJhbGciOiJFUzI1NiIsInR5cCI6InZjK2p3dCJ9.e30.c2ln",
	}, nil
}

// The v2-first rule holds for any envelope a presentation is built with, not
// only for the ones the SDK builds from a vc.JOSECredential.
func TestJSONPresentation_RefusesACallersEnvelopeUnderV1(t *testing.T) {
	contents := envelopedVPContents(envelopeCredential{})
	contents.Context = []interface{}{"https://www.w3.org/2018/credentials/v1"}
	_, err := vp.NewJSONPresentation(contents)
	if !errors.Is(err, vp.ErrCredentialNotCarried) || !strings.Contains(err.Error(), "credentials/v2") {
		t.Fatalf("err = %v, want ErrCredentialNotCarried naming the v2 context", err)
	}
}

// badEnvelopeCredential serializes to an envelope that breaks VCDM 2.0
// §4.13: its data: URL names vc+sd-jwt over a token typed vc+jwt.
type badEnvelopeCredential struct{ vc.Credential }

func (badEnvelopeCredential) Serialize() (interface{}, error) {
	return map[string]interface{}{
		"@context": "https://www.w3.org/ns/credentials/v2",
		"type":     "EnvelopedVerifiableCredential",
		"id":       "data:application/vc+sd-jwt,eyJhbGciOiJFUzI1NiIsInR5cCI6InZjK2p3dCJ9.e30.c2ln",
	}, nil
}

// A presentation is built and signed by the envelope rules it is read by: one
// the SDK would refuse when read back is refused when built.
func TestJSONPresentation_BuildsByTheEnvelopeRulesItReadsBy(t *testing.T) {
	if _, err := vp.NewJSONPresentation(envelopedVPContents(badEnvelopeCredential{})); err == nil {
		t.Fatal("built a presentation whose envelope it refuses on reading")
	}
}

// Reading checks the @context before it opens any envelope, so a malformed
// envelope under a v1 context is refused for the context; and a single
// envelope object, not in a list, is held to the rule too.
func TestJSONPresentation_ReadingChecksTheContextFirst(t *testing.T) {
	malformed := map[string]interface{}{
		"@context": "https://www.w3.org/ns/credentials/v2",
		"type":     "EnvelopedVerifiableCredential",
		"id":       "data:application/jwt,eyJhbGciOiJFUzI1NiJ9.e30.c2ln",
	}
	good, _ := envelopeCredential{}.Serialize()
	for name, vcs := range map[string]interface{}{
		"malformed envelope in a list": []interface{}{malformed},
		"single envelope object":       good,
	} {
		t.Run(name, func(t *testing.T) {
			doc := map[string]interface{}{
				"@context":             "https://www.w3.org/2018/credentials/v1",
				"type":                 []interface{}{"VerifiablePresentation"},
				"holder":               envelopeDID,
				"verifiableCredential": vcs,
			}
			_, err := vp.ParseJSONPresentation(mustMarshal(t, doc))
			if !errors.Is(err, vp.ErrCredentialNotCarried) {
				t.Fatalf("err = %v, want ErrCredentialNotCarried", err)
			}
		})
	}
}

const envelopeContext = "https://issuer-ctx.example/v1"

// servesEnvelopeContext serves envelopeContext and refuses any other URL.
type servesEnvelopeContext struct{}

func (servesEnvelopeContext) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != envelopeContext {
		return nil, fmt.Errorf("network access is forbidden: %s", r.URL)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/ld+json"}},
		Body: io.NopCloser(strings.NewReader(`{"@context":{"issuerTerm":"https://issuer-ctx.example/issuerTerm"}}`)), Request: r}, nil
}

// An envelope is a node below verifiableCredential: under WithLegacyDocuments
// its own @context meets the contexts approved for credentials, as a carried
// credential's does, though vc reads the token and never the envelope.
func TestJSONPresentation_LegacyDocumentsApprovesAnEnvelopeContextThroughTheCredentialList(t *testing.T) {
	processor.SetDocumentLoaderHTTPClient(&http.Client{Transport: servesEnvelopeContext{}})
	t.Cleanup(func() { processor.SetDocumentLoaderHTTPClient(nil) })
	resolver, prov := joseVPFixture(t, envelopeDID)
	cred := signedJOSECredential(t, resolver, prov, "urn:uuid:enveloped-legacy")
	doc := signedJSONVP(t, resolver, prov, envelopedVPContents(cred))
	delete(doc, "proof")
	doc["holder"] = legacyOwnProofHolder
	envelopeCtx := []interface{}{"https://www.w3.org/ns/credentials/v2", envelopeContext}
	doc["verifiableCredential"].([]interface{})[0].(map[string]interface{})["@context"] = envelopeCtx

	// A hex proof, as SDK v1.10.0 and earlier made: the gate refuses it
	// outright when a @context is not approved.
	key, err := gcrypto.HexToECDSA(fixture152VPKey)
	if err != nil {
		t.Fatal(err)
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
	doc["proof"] = map[string]interface{}{
		"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofPurpose": "authentication",
		"created": "2025-01-01T00:00:00Z", "verificationMethod": legacyOwnProofHolder + "#key-1",
		"proofValue": hex.EncodeToString(sig),
	}
	raw := mustMarshal(t, doc)
	verify := []vp.PresentationOpt{vp.WithVerifyProof(), vp.WithResolver(legacyOwnProofResolver(t)), vp.WithLegacyDocuments()}

	approved := vp.WithVCValidation(vc.WithResolver(resolver), vc.WithKnownContexts(envelopeCtx))
	if _, err := vp.ParsePresentation(raw, append(verify, approved)...); err != nil {
		t.Errorf("envelope context approved for credentials: %v, want accepted", err)
	}
	_, err = vp.ParsePresentation(raw, append(verify, vp.WithVCValidation(vc.WithResolver(resolver)))...)
	if !errors.Is(err, vc.ErrUnknownContext) {
		t.Errorf("envelope context approved nowhere: err = %v, want ErrUnknownContext", err)
	}
}
