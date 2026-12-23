package vp_test

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

const (
	credentialsV1 = "https://www.w3.org/2018/credentials/v1"
	credentialsV2 = "https://www.w3.org/ns/credentials/v2"
	securityVocab = "https://w3id.org/security#"
)

// capturedPresentation is a presentation signed for challenge "A" and domain
// "a.example", as someone who captured it holds it: JSON and no key.
func capturedPresentation(t *testing.T, expires time.Time) (func() map[string]interface{}, vmpkg.ResolverProvider) {
	t.Helper()
	did, priv, resolver := customProofHolder(t)
	pres, err := vp.NewJSONPresentation(vp.PresentationContents{
		Context: []interface{}{credentialsV2}, Types: []string{"VerifiablePresentation"}, Holder: did,
	})
	if err != nil {
		t.Fatal(err)
	}
	proof := &dto.Proof{
		Type: "DataIntegrityProof", Cryptosuite: "ecdsa-rdfc-2019",
		Created: "2026-01-01T00:00:00Z", Expires: expires.UTC().Format(time.RFC3339),
		VerificationMethod: did + "#key-1", ProofPurpose: "authentication",
		Challenge: "A", Domain: dto.StringOrStrings{"a.example"},
	}
	docHash, err := pres.GetSigningInput()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := pres.CreateProofSigning(docHash, proof)
	if err != nil {
		t.Fatal(err)
	}
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	proof.ProofValue = vmpkg.EncodeMultibaseKey(sig)
	if err := pres.AddCustomProof(proof); err != nil {
		t.Fatal(err)
	}
	raw, err := pres.GetContents()
	if err != nil {
		t.Fatal(err)
	}
	return func() map[string]interface{} {
		var doc map[string]interface{}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}, resolver
}

// aliasedContext defines the proof terms with the IRIs credentials/v2 gives
// them, so the proof signs the same RDF, except that the member named hidden is
// written as "signed" and its own name is @index, which RDF does not carry.
func aliasedContext(hidden string) []interface{} {
	const xsdDateTime = "http://www.w3.org/2001/XMLSchema#dateTime"
	terms := map[string]interface{}{
		"DataIntegrityProof": securityVocab + "DataIntegrityProof",
		"authentication":     securityVocab + "authenticationMethod",
		"cryptosuite":        map[string]interface{}{"@id": securityVocab + "cryptosuite", "@type": securityVocab + "cryptosuiteString"},
		"proofPurpose":       map[string]interface{}{"@id": securityVocab + "proofPurpose", "@type": "@vocab"},
		"verificationMethod": map[string]interface{}{"@id": securityVocab + "verificationMethod", "@type": "@id"},
		"created":            map[string]interface{}{"@id": "http://purl.org/dc/terms/created", "@type": xsdDateTime},
		"expires":            map[string]interface{}{"@id": securityVocab + "expiration", "@type": xsdDateTime},
		"challenge":          securityVocab + "challenge",
		"domain":             securityVocab + "domain",
	}
	terms["signed"] = terms[hidden]
	terms[hidden] = "@index"
	return []interface{}{credentialsV1, terms}
}

// challenge, domain and expires are read from the proof by name, and the proof
// signs its RDF. Someone who captured a presentation rewrites its @context so
// that the name carries a value of their choice and the signed value sits under
// another one; the signature still holds, so the names have to be held to it.
func TestJSONPresentation_RefusesAReplayUnderARewrittenContext(t *testing.T) {
	future, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	for name, tc := range map[string]struct {
		member   string
		value    string
		expires  time.Time
		accepted []vp.PresentationOpt
	}{
		"challenge": {"challenge", "B", future, []vp.PresentationOpt{vp.WithExpectedChallenge("B"), vp.WithExpectedDomain("a.example")}},
		"domain":    {"domain", "b.example", future, []vp.PresentationOpt{vp.WithExpectedChallenge("A"), vp.WithExpectedDomain("b.example")}},
		"expires":   {"expires", "2999-01-01T00:00:00Z", past, []vp.PresentationOpt{vp.WithExpectedChallenge("A"), vp.WithExpectedDomain("a.example")}},
	} {
		t.Run(name, func(t *testing.T) {
			captured, resolver := capturedPresentation(t, tc.expires)
			doc := captured()
			doc["@context"] = aliasedContext(tc.member)
			p := doc["proof"].(map[string]interface{})
			p["signed"], p[tc.member] = p[tc.member], tc.value
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			opts := append([]vp.PresentationOpt{vp.WithVerifyProof(), vp.WithResolver(resolver)}, tc.accepted...)
			if _, err := vp.ParsePresentation(raw, opts...); !errors.Is(err, vp.ErrUnknownContext) {
				t.Fatalf("context not approved: err = %v, want ErrUnknownContext", err)
			}
			// Approving the rewritten context does not let the names lie.
			opts = append(opts, vp.WithKnownContexts(doc["@context"]))
			if _, err := vp.ParsePresentation(raw, opts...); !errors.Is(err, vp.ErrNotCompactedForm) {
				t.Fatalf("err = %v, want ErrNotCompactedForm", err)
			}
		})
	}
}

// encoding/json matches a struct field in any case, so "Challenge" beside
// "challenge" used to land in the same field, whichever came last. The order is
// random, so the signature could be checked with one and the replay check read
// the other: many tries stand for the orders.
func TestJSONPresentation_RefusesAReplayUnderANameThatDiffersOnlyByCase(t *testing.T) {
	captured, resolver := capturedPresentation(t, time.Now().Add(time.Hour))
	doc := captured()
	doc["proof"].(map[string]interface{})["Challenge"] = "B"
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if _, err := vp.ParsePresentation(raw, vp.WithVerifyProof(), vp.WithResolver(resolver),
			vp.WithExpectedChallenge("B"), vp.WithExpectedDomain("a.example")); err == nil {
			t.Fatal(`a presentation signed for challenge "A" was accepted for "B"`)
		}
	}
}

// Control: the aliased context alone changes nothing the proof signs, so the
// tests above fail on the names and not on the signature. A verifier that
// approves the rewritten context (VC Data Integrity 1.0 §4.6) accepts it.
func TestJSONPresentation_TheRewrittenContextKeepsTheSignedRDF(t *testing.T) {
	captured, resolver := capturedPresentation(t, time.Now().Add(time.Hour))
	doc := captured()
	context := aliasedContext("nonce")
	delete(context[1].(map[string]interface{}), "nonce")
	delete(context[1].(map[string]interface{}), "signed")
	doc["@context"] = context
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vp.ParsePresentation(raw, vp.WithVerifyProof(), vp.WithResolver(resolver), vp.WithKnownContexts(context),
		vp.WithExpectedChallenge("A"), vp.WithExpectedDomain("a.example")); err != nil {
		t.Fatalf("the same members under a context that keeps their meaning: %v", err)
	}
}
