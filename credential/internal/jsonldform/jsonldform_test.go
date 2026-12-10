package jsonldform

import (
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/compactform"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

var rules = compactform.Rules{Single: []string{"issuer", "validUntil"}, Nodes: []string{"credentialSubject"}, NamedVCDMTerms: true}

// VC Data Model 2.0 §5.2: "If a conforming document does not use JSON-LD
// Contexts that define all terms used, it MUST include the
// https://www.w3.org/ns/credentials/undefined-terms/v2 as the last value".
func TestUndefinedTerms(t *testing.T) {
	const v2, undefined = vcdm.ContextV2, vcdm.ContextUndefinedTermsV2
	own := map[string]interface{}{"favouriteColour": "https://example.org/#favouriteColour"}
	doc := func(contexts ...interface{}) map[string]interface{} {
		return map[string]interface{}{
			"@context": contexts, "type": []interface{}{"VerifiableCredential"}, "issuer": "did:example:i",
			"credentialSubject": map[string]interface{}{"id": "did:example:s", "favouriteColour": "blue"},
		}
	}
	cases := []struct {
		name string
		doc  map[string]interface{}
		// conforms is what Check says, and CheckJSON when no proof
		// expands the document; judged whether it still looks when one does.
		conforms, judged bool
	}{
		{"defined by its own context", doc(v2, own), true, false},
		{"undefined", doc(v2), false, false},
		{"undefined-terms last", doc(v2, undefined), true, false},
		{"undefined-terms in the middle, every term defined", doc(v2, undefined, own), true, true},
		{"undefined-terms in the middle, a term undefined", doc(v2, undefined, map[string]interface{}{"other": "https://example.org/#other"}), false, true},
		{"undefined-terms in the middle and last", doc(v2, undefined, own, undefined), true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := append([]interface{}(nil), tc.doc["@context"].([]interface{})...)
			err := Check(tc.doc, rules, processor.JSONLDLimits{})
			if tc.conforms != (err == nil) || (err != nil && !errors.Is(err, vcdm.ErrNonConformingDocument)) {
				t.Errorf("Check = %v, want conforming %v", err, tc.conforms)
			}
			// The terms of the proof are its suite's: jwt is in no context here.
			tc.doc["proof"] = map[string]interface{}{"type": "JwtProof2020", "jwt": "a.b.c"}
			for _, proofExpands := range []bool{true, false} {
				err = CheckJSON(tc.doc, rules, Covered{Terms: proofExpands, CompactedForm: true}, processor.JSONLDLimits{})
				refused := !tc.conforms && (tc.judged || !proofExpands)
				if refused != errors.Is(err, vcdm.ErrNonConformingDocument) || (!refused && err != nil) {
					t.Errorf("CheckJSON, proofExpands %v = %v, want refused %v", proofExpands, err, refused)
				}
			}
			if !reflect.DeepEqual(tc.doc["@context"], before) {
				t.Errorf("the caller's @context changed: %v", tc.doc["@context"])
			}
		})
	}
}

// VC Data Model 1.1 does not say where undefined-terms/v2 stands, nor that
// every term is defined.
func TestCheckJSON_A11DocumentHasNoSuchRule(t *testing.T) {
	doc := map[string]interface{}{
		"@context": []interface{}{vcdm.ContextV1, vcdm.ContextUndefinedTermsV2, map[string]interface{}{"other": "https://example.org/#other"}},
		"type":     []interface{}{"VerifiableCredential"}, "issuer": "did:example:i",
		"credentialSubject": map[string]interface{}{"favouriteColour": "blue"},
	}
	for _, proofExpands := range []bool{true, false} {
		if err := CheckJSON(doc, rules, Covered{Terms: proofExpands}, processor.JSONLDLimits{}); err != nil {
			t.Errorf("proofExpands %v: %v", proofExpands, err)
		}
	}
}

// The terms of a carried credential's proof are its suite's too: no context
// here defines jwt. The credential's own terms are still judged.
func TestCheckJSON_TheProofOfACarriedCredential(t *testing.T) {
	credential := func(subject map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{
			"@context": []interface{}{vcdm.ContextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": "did:example:i",
			"credentialSubject": subject, "proof": map[string]interface{}{"type": "JwtProof2020", "jwt": "a.b.c"},
		}
	}
	defined := credential(map[string]interface{}{"id": "did:example:s"})
	undefined := credential(map[string]interface{}{"id": "did:example:s", "favouriteColour": "blue"})
	for name, tc := range map[string]struct {
		carried  interface{}
		conforms bool
	}{
		"one":                        {defined, true},
		"a list":                     {[]interface{}{defined, defined}, true},
		"one with an undefined term": {[]interface{}{defined, undefined}, false},
	} {
		doc := map[string]interface{}{
			"@context": []interface{}{vcdm.ContextV2}, "type": []interface{}{"VerifiablePresentation"},
			"verifiableCredential": tc.carried,
		}
		err := CheckJSON(doc, rules, Covered{CompactedForm: true}, processor.JSONLDLimits{})
		if tc.conforms != (err == nil) || (err != nil && !errors.Is(err, vcdm.ErrNonConformingDocument)) {
			t.Errorf("%s: err = %v, want conforming %v", name, err, tc.conforms)
		}
		if _, kept := defined["proof"]; !kept {
			t.Fatalf("%s: the caller's credential lost its proof", name)
		}
	}
}

// What stops the expansion without blaming the document keeps its own error.
func TestCheck_AnUnjudgedDocumentIsNotCalledNonConforming(t *testing.T) {
	doc := map[string]interface{}{
		"@context": []interface{}{vcdm.ContextV2, vcdm.ContextUndefinedTermsV2, "http://127.0.0.1:1/ctx.jsonld"},
		"type":     []interface{}{"VerifiableCredential"}, "issuer": "did:example:i",
	}
	whole := func(doc map[string]interface{}, limits processor.JSONLDLimits) error {
		return Check(doc, rules, limits)
	}
	form := func(doc map[string]interface{}, limits processor.JSONLDLimits) error {
		last := map[string]interface{}{"@context": []interface{}{vcdm.ContextV2, "http://127.0.0.1:1/ctx.jsonld"}, "type": doc["type"], "issuer": doc["issuer"]}
		return CheckJSON(last, rules, Covered{Terms: true}, limits)
	}
	undefinedTerms := func(doc map[string]interface{}, limits processor.JSONLDLimits) error {
		return CheckJSON(doc, rules, Covered{Terms: true, CompactedForm: true}, limits)
	}
	for name, check := range map[string]func(map[string]interface{}, processor.JSONLDLimits) error{"Check": whole, "CheckJSON": undefinedTerms, "CheckJSON, compacted form": form} {
		err := check(doc, processor.JSONLDLimits{})
		if !errors.Is(err, processor.ErrContextAddress) || errors.Is(err, vcdm.ErrNonConformingDocument) {
			t.Errorf("%s: err = %v, want processor.ErrContextAddress alone", name, err)
		}
		if err := check(doc, processor.JSONLDLimits{MaxValues: 1}); err == nil || errors.Is(err, vcdm.ErrNonConformingDocument) || errors.Is(err, processor.ErrContextAddress) {
			t.Errorf("%s: err = %v, want the caller's limit reported", name, err)
		}
	}
}

// A member of the data model written as its IRI is there for JSON-LD and not
// for a reader by name.
func TestCompactedForm(t *testing.T) {
	doc := map[string]interface{}{
		"@context": []interface{}{vcdm.ContextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": "did:example:i",
		"credentialSubject": map[string]interface{}{"id": "did:example:s"},
		"https://www.w3.org/2018/credentials#validUntil": map[string]interface{}{
			"@type": "http://www.w3.org/2001/XMLSchema#dateTime", "@value": "2020-01-01T00:00:00Z"},
	}
	for name, err := range map[string]error{
		"Check":     Check(doc, rules, processor.JSONLDLimits{}),
		"CheckJSON": CheckJSON(doc, rules, Covered{Terms: true}, processor.JSONLDLimits{}),
	} {
		if !errors.Is(err, vcdm.ErrNonConformingDocument) || !errors.Is(err, processor.ErrNotCompactedForm) {
			t.Errorf("%s: err = %v, want ErrNonConformingDocument and ErrNotCompactedForm", name, err)
		}
	}
	if err := CheckJSON(doc, rules, Covered{Terms: true, CompactedForm: true}, processor.JSONLDLimits{}); err != nil {
		t.Errorf("CheckJSON checked the form again: %v", err)
	}
}

// The payload of a JWT holds claims beside the document. One no context
// defines is ignored (VC-JOSE-COSE §5.4), at the root only.
func TestCheckToken_AClaimNoContextDefines(t *testing.T) {
	payload := func(with map[string]interface{}) map[string]interface{} {
		doc := map[string]interface{}{
			"@context": []interface{}{vcdm.ContextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": "did:example:i",
			"credentialSubject": map[string]interface{}{"id": "did:example:s"},
		}
		for k, v := range with {
			doc[k] = v
		}
		return doc
	}
	claims := map[string]interface{}{"client_id": "c", "https://idp.example.org/claims": map[string]interface{}{"t": "x"}, "urn:example:roles": []interface{}{"admin", nil}, "amr": []interface{}{"pwd", nil}, "status": map[string]interface{}{"status_list": map[string]interface{}{"idx": 1}}}
	if err := CheckToken(payload(claims), rules, processor.JSONLDLimits{}); err != nil {
		t.Errorf("claims no context defines: %v", err)
	}
	if err := Check(payload(claims), rules, processor.JSONLDLimits{}); !errors.Is(err, vcdm.ErrNonConformingDocument) {
		t.Errorf("Check: err = %v, want ErrNonConformingDocument", err)
	}
	for name, doc := range map[string]map[string]interface{}{
		"an undefined term in the subject": payload(map[string]interface{}{"client_id": "c", "credentialSubject": map[string]interface{}{"id": "did:example:s", "favouriteColour": "blue"}}),
		"an undefined type":                payload(map[string]interface{}{"client_id": "c", "type": []interface{}{"VerifiableCredential", "Undefined"}}),
		"undefined-terms/v2 not last":      payload(map[string]interface{}{"client_id": "c", "@context": []interface{}{vcdm.ContextV2, vcdm.ContextUndefinedTermsV2, map[string]interface{}{"a": "https://example.org/a"}}}),
		"a data model member as its IRI":   payload(map[string]interface{}{"client_id": "c", "https://www.w3.org/2018/credentials#validUntil": "2020-01-01T00:00:00Z"}),
	} {
		if err := CheckToken(doc, rules, processor.JSONLDLimits{}); !errors.Is(err, vcdm.ErrNonConformingDocument) {
			t.Errorf("%s: err = %v, want ErrNonConformingDocument", name, err)
		}
	}
}

// "All claims that are not understood MUST be ignored" (VC-JOSE-COSE §5.4), and
// RFC 7519 §4 compares names exactly: ValidUntil is not validUntil, and the
// names of VC Data Model 1.1 are claims like any other in a 2.0 token.
func TestCheckToken_AClaimLikeADataModelMember(t *testing.T) {
	doc := map[string]interface{}{
		"@context": []interface{}{vcdm.ContextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": "did:example:i",
		"credentialSubject": map[string]interface{}{"id": "did:example:s"},
		"ValidUntil":        "2020-01-01T00:00:00Z", "Nonce": "n", "issuanceDate": "2026-01-01T00:00:00Z", "cred:validUntil": "2020-01-01T00:00:00Z",
	}
	if err := CheckToken(doc, rules, processor.JSONLDLimits{}); err != nil {
		t.Error(err)
	}
}

// What is named by its IRI in a vocabulary of the data model belongs to the
// document, also when no context defines it: a token is judged on it as a
// payload without claims is.
func TestCheckToken_ADataModelMemberAsItsIRI(t *testing.T) {
	for _, tc := range []struct {
		name         string
		presentation bool
		refused      bool
	}{
		{"https://www.w3.org/2018/credentials#validUntil", false, true},
		{"https://www.w3.org/2018/credentials#validUntil", true, true},
		{"https://www.w3.org/ns/credentials/status#statusPurpose", false, true},
		// A holder may map an extension term to such an IRI (vp godoc).
		{"https://www.w3.org/ns/credentials/status#statusPurpose", true, false},
	} {
		rules := rules
		if tc.presentation {
			rules = compactform.Rules{OwnSingle: [][]string{{"validUntil"}}, Nodes: []string{"holder"}}
		}
		doc := map[string]interface{}{
			"@context": []interface{}{vcdm.ContextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": "did:example:i",
			"credentialSubject": map[string]interface{}{"id": "did:example:s"}, tc.name: "2020-01-01T00:00:00Z",
		}
		for route, err := range map[string]error{
			"CheckToken": CheckToken(doc, rules, processor.JSONLDLimits{}),
			"Check":      Check(doc, rules, processor.JSONLDLimits{}),
		} {
			if tc.refused != errors.Is(err, processor.ErrNotCompactedForm) || tc.refused != errors.Is(err, vcdm.ErrNonConformingDocument) || (!tc.refused && err != nil) {
				t.Errorf("%s, %s, presentation %v: err = %v, want refused %v", route, tc.name, tc.presentation, err, tc.refused)
			}
		}
	}
}

// A payload that is no JSON-LD at all has no claims to tell apart.
func TestCheckToken_ABrokenContextBlamesTheDocument(t *testing.T) {
	doc := map[string]interface{}{
		"@context": []interface{}{vcdm.ContextV2, map[string]interface{}{"a": map[string]interface{}{"@id": float64(1)}}},
		"type":     []interface{}{"VerifiableCredential"}, "issuer": "did:example:i", "client_id": "c",
	}
	if err := CheckToken(doc, rules, processor.JSONLDLimits{}); !errors.Is(err, vcdm.ErrNonConformingDocument) {
		t.Errorf("err = %v, want ErrNonConformingDocument", err)
	}
}

// A context that cannot be loaded says nothing about the document, so the
// payload with its claims still in it is not judged in its place.
func TestCheckToken_AContextThatCannotBeLoaded(t *testing.T) {
	requests := 0
	processor.SetDocumentLoaderHTTPClient(&http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if requests++; requests == 1 {
			return nil, errors.New("connection reset")
		}
		return &http.Response{StatusCode: http.StatusOK, Request: r, Header: http.Header{"Content-Type": {"application/ld+json"}},
			Body: io.NopCloser(strings.NewReader(`{"@context": {"a": "https://example.org/a"}}`))}, nil
	})})
	t.Cleanup(func() { processor.SetDocumentLoaderHTTPClient(nil) })
	doc := map[string]interface{}{
		"@context": []interface{}{vcdm.ContextV2, "https://contexts.example.org/flaky"}, "type": []interface{}{"VerifiableCredential"}, "issuer": "did:example:i",
		"credentialSubject": map[string]interface{}{"id": "did:example:s"}, "client_id": "c",
	}
	if err := CheckToken(doc, rules, processor.JSONLDLimits{}); !errors.Is(err, processor.ErrContextLoad) || errors.Is(err, vcdm.ErrNonConformingDocument) {
		t.Errorf("err = %v, want ErrContextLoad alone", err)
	}
	if err := CheckToken(doc, rules, processor.JSONLDLimits{}); err != nil {
		t.Errorf("once the context loads: %v", err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Telling the claims apart processes the contexts of the payload too, so the
// caller's limit holds there.
func TestCheckToken_TheLimitsHoldForItsClaims(t *testing.T) {
	doc := map[string]interface{}{
		"@context": []interface{}{vcdm.ContextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": "did:example:i",
		"credentialSubject": map[string]interface{}{"id": "did:example:s"}, "client_id": []interface{}{"1", "2", "3", "4", "5", "6", "7", "8"},
	}
	if err := CheckToken(doc, rules, processor.JSONLDLimits{MaxValues: 12}); !errors.Is(err, processor.ErrTooManyValues) || errors.Is(err, vcdm.ErrNonConformingDocument) {
		t.Errorf("err = %v, want ErrTooManyValues alone", err)
	}
}

// The terms of a proof are its suite's, so the comparison leaves them out as
// the expansion does: here a status# term only the proof holds.
func TestCheckJSON_ComparesTheDocumentWithoutItsProof(t *testing.T) {
	doc := map[string]interface{}{
		"@context": []interface{}{vcdm.ContextV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": "did:example:i",
		"credentialSubject": map[string]interface{}{"id": "did:example:s"},
		"proof":             map[string]interface{}{"type": "JwtProof2020", "jwt": "a.b.c", "https://www.w3.org/ns/credentials/status#unheardOf": "x"},
	}
	if err := CheckJSON(doc, rules, Covered{}, processor.JSONLDLimits{}); err != nil {
		t.Error(err)
	}
}
