package compactform

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// Under the v1 context, which defines the prefix cred, a VCDM 2.0 term comes
// out of the known form as a compact IRI.
func TestCheck_VCDMTermAsCompactIRI(t *testing.T) {
	body := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/2018/credentials/v1", map[string]interface{}{
			"cm": map[string]interface{}{"@id": "https://www.w3.org/2018/credentials#confidenceMethod", "@type": "@id"}}},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            "did:example:issuer",
		"issuanceDate":      "2020-01-01T00:00:00Z",
		"credentialSubject": map[string]interface{}{"id": "did:example:holder"},
		"cm":                "urn:x:1",
	}
	err := Check(body, Rules{Single: []string{"issuer"}, Nodes: []string{"credentialSubject"}, NamedVCDMTerms: true}, processor.JSONLDOptions{})
	if !errors.Is(err, processor.ErrNotCompactedForm) {
		t.Fatalf("err = %v, want ErrNotCompactedForm", err)
	}
}

// Only a language tag may differ from the own form by case. The holder's
// context gives two spellings one IRI, so the value comes out under the other.
func TestCheck_OnlyTagsIgnoreCase(t *testing.T) {
	for name, c := range map[string]struct{ terms, subject map[string]interface{} }{
		"claim name": {
			map[string]interface{}{
				"Title": map[string]interface{}{"@id": "https://example.org/title", "@language": "en"},
				"title": "https://example.org/title"},
			map[string]interface{}{"Title": map[string]interface{}{"@value": "x", "@language": "fr"}}},
		"claim value": {
			map[string]interface{}{
				"role":  map[string]interface{}{"@id": "https://example.org/role", "@type": "@vocab"},
				"ADMIN": map[string]interface{}{"@id": "https://example.org/admin", "@type": "http://www.w3.org/2001/XMLSchema#date"},
				"admin": "https://example.org/admin"},
			map[string]interface{}{"role": "ADMIN"}},
	} {
		t.Run(name, func(t *testing.T) {
			err := Check(map[string]interface{}{
				"@context":          []interface{}{"https://www.w3.org/ns/credentials/v2", c.terms},
				"type":              []interface{}{"VerifiableCredential"},
				"issuer":            "did:example:issuer",
				"credentialSubject": c.subject,
			}, Rules{Single: []string{"issuer"}, Nodes: []string{"credentialSubject"}}, processor.JSONLDOptions{})
			if !errors.Is(err, processor.ErrNotCompactedForm) {
				t.Fatalf("err = %v, want ErrNotCompactedForm", err)
			}
		})
	}
}

// RDF has no tree: each document below states what its original states, so a
// proof over the original holds for it, and hides a member from a reader who
// looks where the data model puts it.
func TestCheck_AStatementMovedToAnotherNodeObject(t *testing.T) {
	const past, status = "2020-01-01T00:00:00Z", "https://example.org/list#1"
	terms := object{
		"about": object{"@id": "https://example.org/about", "@type": "@id"}, "degree": "https://example.org/degree",
		"data": object{"@id": "https://example.org/data", "@type": "@json"}, "terms": object{"@id": vcdmTerms + "termsOfUse", "@type": "@id"}}
	rules := Rules{
		Single: []string{"issuer", "validUntil"}, Nodes: []string{"credentialSubject", "credentialStatus"},
		Read: []string{"credentialStatus"}, Members: []string{"termsOfUse"}, NamedVCDMTerms: true}
	// doc is a credential with the members of with; nil takes one away.
	doc := func(with object) object {
		d := object{
			"@context": []interface{}{vcdmV2, terms}, "id": "urn:example:1", "type": "VerifiableCredential",
			"issuer": "did:example:issuer", "validUntil": past,
			"credentialSubject": object{"id": "did:example:subject", "degree": "BSc"},
		}
		for k, v := range with {
			if d[k] = v; v == nil {
				delete(d, k)
			}
		}
		return d
	}
	dated := func(id string) object {
		return object{"id": id, "type": "VerifiableCredential", "validUntil": past}
	}
	entry := object{"id": status, "type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "1", "statusListCredential": "https://example.org/list"}
	policy := object{"id": "urn:example:policy", "type": "BitstringStatusList"}
	for name, tc := range map[string]struct {
		signed, shown object
		path          string
	}{
		"@included":          {doc(nil), doc(object{"validUntil": nil, "@included": dated("urn:example:1")}), "@included"},
		"@included, aliased": {doc(nil), doc(object{"@context": []interface{}{vcdmV2, terms, object{"others": "@included"}}, "validUntil": nil, "others": dated("urn:example:1")}), "@included"},
		"a label for a credential without an id": {doc(object{"id": nil}),
			doc(object{"id": "_:c", "validUntil": nil, "@included": dated("_:c")}), "@included"},
		"@included in the subject": {doc(nil), doc(object{"validUntil": nil,
			"credentialSubject": object{"id": "did:example:subject", "degree": "BSc", "@included": dated("urn:example:1")}}), "credentialSubject.@included"},
		"a claim of the subject": {doc(nil), doc(object{"credentialSubject": object{"id": "did:example:subject"},
			"@included": object{"id": "did:example:subject", "degree": "BSc"}}), "@included"},
		"@reverse": {doc(nil), doc(object{"validUntil": nil, "credentialSubject": object{"id": "did:example:subject", "degree": "BSc",
			"@reverse": object{vcdmTerms + "credentialSubject": dated("urn:example:1")}}}), "credentialSubject.@reverse"},
		"a reference the issuer made": {
			doc(object{"credentialSubject": object{"id": "did:example:subject", "about": "urn:example:1"}}),
			doc(object{"validUntil": nil, "credentialSubject": object{"id": "did:example:subject", "about": dated("urn:example:1")}}),
			"credentialSubject.https://example.org/about.validUntil"},
		"one of several references": {
			doc(object{"credentialSubject": object{"id": "did:example:subject", "about": []interface{}{"urn:example:2", "urn:example:1"}}}),
			doc(object{"validUntil": nil, "credentialSubject": object{"id": "did:example:subject", "about": []interface{}{"urn:example:2", dated("urn:example:1")}}}),
			"credentialSubject.https://example.org/about[1].validUntil"},
		"a status entry in two parts": {doc(object{"credentialStatus": entry}),
			doc(object{"credentialStatus": []interface{}{object{"id": status, "type": "BitstringStatusListEntry"}, entry}}), "credentialStatus[1]"},
		"the terms of use under another name": {doc(object{"termsOfUse": policy}), doc(object{"terms": policy}), "termsOfUse"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := Check(tc.signed, rules, processor.JSONLDOptions{}); err != nil {
				t.Fatalf("the original: %v", err)
			}
			signed, err := processor.Canonicalize(tc.signed)
			if err != nil {
				t.Fatal(err)
			}
			shown, err := processor.Canonicalize(tc.shown)
			if err != nil || !bytes.Equal(signed, shown) {
				t.Fatalf("the two do not state the same (err %v):\n%s\n%s", err, signed, shown)
			}
			err = Check(tc.shown, rules, processor.JSONLDOptions{})
			if !errors.Is(err, processor.ErrNotCompactedForm) || !strings.Contains(err.Error(), `"`+tc.path+`"`) {
				t.Fatalf("err = %v, want ErrNotCompactedForm at %s", err, tc.path)
			}
		})
	}

	// No context names the dates of a presentation, so one in a second node
	// object comes out as its IRI.
	presentation := object{
		"@context": []interface{}{vcdmV2, terms, object{"until": object{"@id": vcdmTerms + "validUntil", "@type": "http://www.w3.org/2001/XMLSchema#dateTime"}}},
		"id":       "urn:example:1", "type": "VerifiablePresentation", "holder": object{"id": "did:example:holder", "about": object{"id": "urn:example:1", "until": past}},
	}
	if err := Check(presentation, Rules{OwnSingle: [][]string{{"validUntil"}}, Nodes: []string{"holder"}}, processor.JSONLDOptions{}); !errors.Is(err, processor.ErrNotCompactedForm) {
		t.Errorf("a presentation's date in a second node object: err = %v, want ErrNotCompactedForm", err)
	}

	// Under the 1.1 context a VC Data Model IRI comes out as cred:validUntil.
	v11 := func(with object) object {
		d := object{
			"@context": []interface{}{"https://www.w3.org/2018/credentials/v1", object{"until": object{"@id": vcdmTerms + "expirationDate", "@type": "http://www.w3.org/2001/XMLSchema#dateTime"}, "expirationDate": object{"@id": vcdmTerms + "expirationDate", "@type": "http://www.w3.org/2001/XMLSchema#dateTime"}}},
			"type":     "VerifiablePresentation", "holder": "did:example:holder",
		}
		for k, v := range with {
			d[k] = v
		}
		return d
	}
	dates := Rules{OwnSingle: [][]string{{"validUntil", "expirationDate"}}, Nodes: []string{"holder"}, Counts: []string{"verifiableCredential"}}
	if err := Check(v11(object{"expirationDate": past}), dates, processor.JSONLDOptions{}); err != nil {
		t.Errorf("a 1.1 presentation with its date by name: %v", err)
	}
	for k, d := range map[string]object{
		"expirationDate": v11(object{"until": past}),
		"holder":         v11(object{"holder": nil, "cred:holder": "did:example:holder"}),
	} {
		if err := Check(d, dates, processor.JSONLDOptions{}); !errors.Is(err, processor.ErrNotCompactedForm) || !strings.Contains(err.Error(), k) {
			t.Errorf("a 1.1 presentation with its %s under another name: err = %v, want ErrNotCompactedForm", k, err)
		}
	}

	// The 1.1 context has no relatedResource, so this one is the issuer's own.
	v1 := object{
		"@context": []interface{}{"https://www.w3.org/2018/credentials/v1", object{"relatedResource": "https://example.org/related"}},
		"type":     "VerifiableCredential", "issuer": "did:example:issuer", "relatedResource": "A degree", "credentialSubject": object{"id": "did:example:subject"},
	}
	if err := Check(v1, Rules{Single: []string{"issuer"}, Members: []string{"relatedResource"}, NamedVCDMTerms: true}, processor.JSONLDOptions{}); err != nil {
		t.Errorf("a member of the issuer's own under the 1.1 context: %v", err)
	}

	literal := object{"id": "urn:example:1", "validUntil": "x", "@included": "x", "@reverse": "x"}
	for name, d := range map[string]object{
		"a subject that is the credential":     doc(object{"credentialSubject": object{"id": "urn:example:1", "degree": "BSc"}}),
		"an issuer that is the subject":        doc(object{"issuer": object{"id": "did:example:subject", "degree": "MSc"}}),
		"two status entries":                   doc(object{"credentialStatus": []interface{}{entry, object{"id": status + "0", "type": "BitstringStatusListEntry"}}}),
		"two status entries without an id":     doc(object{"credentialStatus": []interface{}{object{"type": "BitstringStatusListEntry", "statusListIndex": "1"}, object{"type": "BitstringStatusListEntry", "statusListIndex": "2"}}}),
		"a JSON literal with the same members": doc(object{"credentialSubject": object{"id": "did:example:subject", "data": literal}}),
	} {
		if err := Check(d, rules, processor.JSONLDOptions{}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
