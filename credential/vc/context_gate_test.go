package vc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

const (
	gateAttackerCtx = "https://attacker.example/ctx"
	gateServedCtx   = "https://issuer-ctx.example/v1"
)

// gateTransport records every request a @context causes. It serves
// gateServedCtx and refuses any other URL.
type gateTransport struct{ urls []string }

func (g *gateTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	g.urls = append(g.urls, r.URL.String())
	if r.URL.String() != gateServedCtx {
		return nil, fmt.Errorf("network access is forbidden: %s", r.URL)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/ld+json"}},
		Body: io.NopCloser(strings.NewReader(`{"@context":{"note":"https://issuer-ctx.example/note"}}`)), Request: r}, nil
}

func recordContextRequests(t *testing.T) *gateTransport {
	t.Helper()
	g := &gateTransport{}
	processor.SetDocumentLoaderHTTPClient(&http.Client{Transport: g})
	t.Cleanup(func() { processor.SetDocumentLoaderHTTPClient(nil) })
	return g
}

// gateResolver counts the DIDs it is asked for and knows none, unless it
// wraps a resolver that does.
type gateResolver struct {
	inner vmpkg.ResolverProvider
	calls int
}

func (g *gateResolver) ResolveDocument(ctx context.Context, did string) (*vmpkg.DIDDocument, error) {
	g.calls++
	if g.inner == nil {
		return nil, errors.New("unknown DID")
	}
	return g.inner.ResolveDocument(ctx, did)
}

const gateCredential = `{
	"@context": ["https://www.w3.org/ns/credentials/v2"],
	"id": "urn:uuid:context-gate", "type": ["VerifiableCredential"], "issuer": "did:example:issuer-179v",
	"validFrom": "2025-01-01T00:00:00Z", "credentialSubject": {"id": "did:example:holder"}}`

// Anyone can write a document with a signature that was never one, so what it
// names is acted on by whoever verifies it. For every suite over the RDF and
// every place a @context can stand, an unapproved one is refused before a DID
// is resolved or a context requested, with and without WithLegacyDocuments
// (VC Data Integrity 1.0 §4.6, #240).
func TestVerify_RefusesAnUnapprovedContextBeforeActingOnIt(t *testing.T) {
	suites := map[string]map[string]interface{}{
		"ecdsa-rdfc-2019":             {"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofValue": "zGarbage"},
		"ecdsa-rdfc-2019 hex":         {"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofValue": strings.Repeat("ab", 64)},
		"ecdsa-sd-2023":               {"type": "DataIntegrityProof", "cryptosuite": "ecdsa-sd-2023", "proofValue": "uGarbage"},
		"EcdsaSecp256k1Signature2019": {"type": "EcdsaSecp256k1Signature2019", "jws": "e30..AAAA"},
		"JsonWebSignature2020":        {"type": "JsonWebSignature2020", "jws": "e30..AAAA"},
	}
	foreign := map[string]interface{}{"@context": gateAttackerCtx, "id": "urn:x"}
	places := map[string]func(doc, proof map[string]interface{}){
		"root": func(doc, _ map[string]interface{}) {
			doc["@context"] = append(doc["@context"].([]interface{}), gateAttackerCtx)
		},
		"body":       func(doc, _ map[string]interface{}) { doc["credentialSubject"] = foreign },
		"root proof": func(_, proof map[string]interface{}) { proof["@context"] = gateAttackerCtx },
		"second root proof": func(doc, proof map[string]interface{}) {
			doc["proof"] = []interface{}{proof, map[string]interface{}{"type": "JwtProof2020", "jwt": "a.b.c", "@context": gateAttackerCtx}}
		},
		"root proof member": func(_, proof map[string]interface{}) {
			proof["@included"] = []interface{}{foreign}
		},
		"member of a second proof": func(doc, proof map[string]interface{}) {
			second := map[string]interface{}{"@included": []interface{}{foreign}}
			for k, v := range proof {
				second[k] = v
			}
			doc["proof"] = []interface{}{proof, second}
		},
		"member of a JwtProof2020 beside it": func(doc, proof map[string]interface{}) {
			doc["proof"] = []interface{}{map[string]interface{}{"type": "JwtProof2020", "jwt": "a.b.c", "x": foreign}, proof}
		},
		"body, a JwtProof2020 first": func(doc, proof map[string]interface{}) {
			doc["credentialSubject"] = foreign
			doc["proof"] = []interface{}{map[string]interface{}{"type": "JwtProof2020", "jwt": "a.b.c"}, proof}
		},
		"body, a JwtProof2020 last": func(doc, proof map[string]interface{}) {
			doc["credentialSubject"] = foreign
			doc["proof"] = []interface{}{proof, map[string]interface{}{"type": "JwtProof2020", "jwt": "a.b.c"}}
		},
	}
	for suite, fields := range suites {
		for place, edit := range places {
			for mode, extra := range map[string][]CredentialOpt{"default": nil, "legacy": {WithLegacyDocuments()}} {
				t.Run(suite+"/"+place+"/"+mode, func(t *testing.T) {
					requests, resolver := recordContextRequests(t), &gateResolver{}
					raw := editJSON(t, []byte(gateCredential), func(doc map[string]interface{}) {
						proof := map[string]interface{}{
							"created": "2025-01-01T00:00:00Z", "proofPurpose": "assertionMethod",
							"verificationMethod": "did:example:issuer-179v#key-1",
						}
						for k, v := range fields {
							proof[k] = v
						}
						doc["proof"] = proof
						edit(doc, proof)
					})
					err := verifyJSON(t, raw, append([]CredentialOpt{WithResolver(resolver)}, extra...))
					if !errors.Is(err, ErrUnknownContext) || !strings.Contains(err.Error(), "vc.WithKnownContexts") {
						t.Errorf("err = %v, want ErrUnknownContext that names vc.WithKnownContexts", err)
					}
					if resolver.calls != 0 || len(requests.urls) != 0 {
						t.Errorf("%d DIDs resolved, contexts requested %q, want none", resolver.calls, requests.urls)
					}
				})
			}
		}
	}
}

// ecdsa-jcs-2019 writes the document's @context into the proof (VC DI ECDSA
// 1.0 §3.3.1), so a proof's own @context is held to the list, not forbidden.
func TestVerify_AnApprovedContextInTheRootProofPasses(t *testing.T) {
	recordContextRequests(t)
	ctx := []interface{}{"https://www.w3.org/ns/credentials/v2", gateServedCtx}
	unsigned := strings.Replace(gateCredential, `credentials/v2"]`, `credentials/v2", "`+gateServedCtx+`"]`, 1)
	for form, sign := range map[string]func(*testing.T, string) ([]byte, []CredentialOpt){"multibase": signCredentialJSON, "hex": signLegacyHexJSON} {
		raw, opts := sign(t, unsigned)
		for name, own := range map[string]interface{}{"the document's": ctx, "a bundled one": ctx[0]} {
			doc := editJSON(t, raw, func(doc map[string]interface{}) { doc["proof"].(map[string]interface{})["@context"] = own })
			for mode, extra := range map[string][]CredentialOpt{"default": nil, "legacy": {WithLegacyDocuments()}} {
				if err := verifyJSON(t, doc, append(append(opts[:1:1], WithKnownContexts(ctx)), extra...)); err != nil {
					t.Errorf("%s, %s, %s: err = %v, want verified", form, name, mode, err)
				}
			}
		}
	}
}

// A holder can add a @context to the proof of a signed credential, and the
// calls a verifier makes next load every @context the credential names. So
// Verify refuses the credential, or those calls request nothing.
func TestVerify_LeavesNoUnapprovedContextForLaterCalls(t *testing.T) {
	raw, opts := signCredentialJSON(t, gateCredential)
	for name, edit := range map[string]func(proof map[string]interface{}){
		"the proof's own": func(proof map[string]interface{}) { proof["@context"] = gateAttackerCtx },
		"in a member of the proof": func(proof map[string]interface{}) {
			proof["@included"] = []interface{}{map[string]interface{}{"@context": gateAttackerCtx, "id": "urn:x"}}
		},
	} {
		doc := editJSON(t, raw, func(doc map[string]interface{}) { edit(doc["proof"].(map[string]interface{})) })
		if err := verifyJSON(t, doc, opts[:1]); err != nil {
			if !errors.Is(err, ErrUnknownContext) {
				t.Errorf("%s: err = %v, want ErrUnknownContext", name, err)
			}
			continue
		}
		cred, err := ParseJSONCredential(doc)
		if err != nil {
			t.Fatal(err)
		}
		// ParseRenderMethods reads nothing of a credential without the member.
		withMethods := CredentialData{"renderMethod": []interface{}{}}
		for k, v := range cred.credentialData {
			withMethods[k] = v
		}
		for call, do := range map[string]func(){
			"Hash":               func() { _, _ = cred.Hash() },
			"LegacyHash":         func() { _, _ = LegacyHash(cred) },
			"ParseRenderMethods": func() { _, _ = ParseRenderMethods(withMethods) },
		} {
			requests := recordContextRequests(t)
			if do(); len(requests.urls) != 0 {
				t.Errorf("%s: Verify accepted the credential and %s requested %q", name, call, requests.urls)
			}
		}
	}
}

// A bundled @context below the root is approved; the compacted form check
// still refuses it, as before.
func TestVerify_ABundledContextInTheBodyIsNotCompactedForm(t *testing.T) {
	raw, opts := signCredentialJSON(t, gateCredential)
	raw = editJSON(t, raw, func(doc map[string]interface{}) {
		doc["credentialSubject"].(map[string]interface{})["@context"] = "https://www.w3.org/ns/credentials/v2"
	})
	if err := verifyJSON(t, raw, opts[:1]); !errors.Is(err, ErrNotCompactedForm) || errors.Is(err, ErrUnknownContext) {
		t.Fatalf("err = %v, want ErrNotCompactedForm", err)
	}
}

// §4.6 names any subtree with an @context member, and the check cannot tell a
// @json value from a node: a JSON Schema that describes @context needs its
// member approved, though nothing in it is loaded. An empty one never passes.
func TestVerify_AContextMemberInsideAJSONValueNeedsApproval(t *testing.T) {
	schema := func(member string) string {
		return `{
			"@context": ["https://www.w3.org/ns/credentials/v2"],
			"id": "https://example.org/schemas/1", "type": ["VerifiableCredential", "JsonSchemaCredential"],
			"issuer": "did:example:issuer-179v", "validFrom": "2025-01-01T00:00:00Z",
			"credentialSubject": {"id": "https://example.org/schemas/1", "type": "JsonSchema",
				"jsonSchema": {"type": "object", "properties": {"@context": ` + member + `}}}}`
	}
	for name, tc := range map[string]struct {
		member   string
		approved interface{}
		refused  error // without approval
		after    error // with it
	}{
		"a schema":    {`{"type": "array"}`, map[string]interface{}{"type": "array"}, ErrUnknownContext, nil},
		"empty map":   {`{}`, map[string]interface{}{}, ErrUnknownContext, nil},
		"a number":    {`5`, 5.0, ErrInvalidContextEntry, nil},
		"null":        {`null`, nil, ErrEmptyContext, ErrEmptyContext},
		"empty array": {`[]`, []interface{}{}, ErrEmptyContext, ErrEmptyContext},
	} {
		t.Run(name, func(t *testing.T) {
			raw, opts := signCredentialJSON(t, schema(tc.member))
			err := verifyJSON(t, raw, opts[:1])
			if !errors.Is(err, tc.refused) || !errors.Is(err, ErrUnknownContext) {
				t.Errorf("not approved: err = %v, want %v", err, tc.refused)
			}
			if hinted := err != nil && strings.Contains(err.Error(), "vc.WithKnownContexts"); hinted != (tc.refused == ErrUnknownContext) {
				t.Errorf("not approved: err = %v, hint to approve = %v", err, hinted)
			}
			if name == "empty map" && errors.Is(err, ErrEmptyContext) {
				t.Errorf("{} is an unapproved value, not an empty @context: %v", err)
			}
			if err := verifyJSON(t, raw, append(opts[:1:1], WithKnownContexts(tc.approved))); !errors.Is(err, tc.after) {
				t.Errorf("approved: err = %v, want %v", err, tc.after)
			}
		})
	}
}

// A credential root without a @context fails the data model check, as before.
func TestVerify_AnEmptyRootContextIsNonConforming(t *testing.T) {
	raw, opts := signCredentialJSON(t, gateCredential)
	for name, edit := range map[string]func(doc map[string]interface{}){
		"null":   func(doc map[string]interface{}) { doc["@context"] = nil },
		"[]":     func(doc map[string]interface{}) { doc["@context"] = []interface{}{} },
		"{}":     func(doc map[string]interface{}) { doc["@context"] = map[string]interface{}{} },
		"absent": func(doc map[string]interface{}) { delete(doc, "@context") },
	} {
		if err := verifyJSON(t, editJSON(t, raw, edit), opts[:1]); !errors.Is(err, ErrNonConformingDocument) {
			t.Errorf("%s: err = %v, want ErrNonConformingDocument", name, err)
		}
	}
}

// signWithProofMember signs gateCredential with ecdsa-rdfc-2019 over a proof
// that carries member, which no signing call of the SDK takes.
func signWithProofMember(t *testing.T, member string, value interface{}) ([]byte, vmpkg.ResolverProvider) {
	t.Helper()
	const did = "did:example:issuer-179v"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := vmpkg.NewP256VM(did, "key-1", &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(gateCredential), &doc); err != nil {
		t.Fatal(err)
	}
	proof := map[string]interface{}{
		"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019", "proofPurpose": "assertionMethod",
		"created": "2025-01-01T00:00:00Z", "verificationMethod": did + "#key-1", member: value,
	}
	config := map[string]interface{}{"@context": doc["@context"]}
	for k, v := range proof {
		config[k] = v
	}
	var digest []byte
	for _, part := range []map[string]interface{}{config, doc} {
		form, err := processor.Canonicalize(part)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(form)
		digest = append(digest, sum[:]...)
	}
	sum := sha256.Sum256(digest)
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	proof["proofValue"] = vmpkg.EncodeMultibaseKey(sig)
	doc["proof"] = proof
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw, vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, vm))
}

// A @context the signer itself put in a proof member is held to the approved
// ones too: the signature does not say what it defines.
func TestVerify_ASignedProofMemberContextNeedsApproval(t *testing.T) {
	requests := recordContextRequests(t)
	raw, inner := signWithProofMember(t, "@included", []interface{}{
		map[string]interface{}{"@context": gateServedCtx, "id": "urn:x", "note": "signed"}})
	requests.urls = nil

	resolver := &gateResolver{inner: inner}
	if err := verifyJSON(t, raw, []CredentialOpt{WithResolver(resolver)}); !errors.Is(err, ErrUnknownContext) {
		t.Errorf("not approved: err = %v, want ErrUnknownContext", err)
	}
	if resolver.calls != 0 || len(requests.urls) != 0 {
		t.Errorf("not approved: %d DIDs resolved, contexts requested %q, want none", resolver.calls, requests.urls)
	}
	if err := verifyJSON(t, raw, []CredentialOpt{WithResolver(resolver), WithKnownContexts(gateServedCtx)}); err != nil {
		t.Errorf("approved: %v", err)
	}
}

// Values built in Go are judged as the JSON they encode to, and a document
// that cannot be written as JSON is refused rather than passed unchecked.
func TestVerify_ContextGateReadsGoValuesAsJSON(t *testing.T) {
	requests := recordContextRequests(t)
	raw, _ := signCredentialJSON(t, gateCredential)
	for name, tc := range map[string]struct {
		subject interface{}
		unknown bool
	}{
		"typed nodes": {[]map[string]interface{}{{"id": "did:example:holder", "@context": []string{gateAttackerCtx}}}, true},
		"not JSON":    {map[string]interface{}{"id": "did:example:holder", "f": func() {}, "@context": gateAttackerCtx}, false},
	} {
		t.Run(name, func(t *testing.T) {
			var doc map[string]interface{}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			doc["credentialSubject"] = tc.subject
			requests.urls = nil
			resolver := &gateResolver{}
			err := (&JSONCredential{credentialData: doc}).Verify(WithResolver(resolver))
			if err == nil || errors.Is(err, ErrUnknownContext) != tc.unknown {
				t.Errorf("err = %v, want ErrUnknownContext = %v", err, tc.unknown)
			}
			if resolver.calls != 0 || len(requests.urls) != 0 {
				t.Errorf("%d DIDs resolved, contexts requested %q, want none", resolver.calls, requests.urls)
			}
		})
	}
}
