package compactform

import (
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

type object = map[string]interface{}

const (
	vcdmV2    = "https://www.w3.org/ns/credentials/v2"
	vcdmTerms = "https://www.w3.org/2018/credentials#"
)

var signedRules = Rules{
	Single:         []string{"issuer", "validUntil"},
	Nodes:          []string{"issuer", "credentialSubject", "credentialStatus"},
	Read:           []string{"credentialStatus"},
	Members:        []string{"credentialSchema", "relatedResource"},
	NamedVCDMTerms: true,
}

func signedDoc(terms object, with object) object {
	doc := object{
		"@context": []interface{}{vcdmV2, terms}, "type": []interface{}{"VerifiableCredential"},
		"issuer": "did:example:issuer", "credentialSubject": object{"id": "did:example:subject"},
	}
	for k, v := range with {
		doc[k] = v
	}
	return doc
}

// The signature covers the JSON, so the signer may write their own claims in
// any form JSON-LD has. Check refuses all but those in passes: on a proof over
// the RDF the holder could have written them.
func TestCheckSigned_TheSignersOwnForm(t *testing.T) {
	const ex = "https://example.org/"
	subject := func(claims object) object {
		claims["id"] = "did:example:subject"
		return object{"credentialSubject": claims}
	}
	passes := map[string]bool{"a type a prefix covers": true, "a JSON array": true, "an empty member under @nest": true, "the name of the document in a language": true}
	for name, doc := range map[string]object{
		"an empty member under @nest":            signedDoc(object{}, object{"@nest": object{"relatedResource": []interface{}{}}}),
		"a term that reads a property backwards": signedDoc(object{"listedBy": object{"@reverse": ex + "lists", "@type": "@id"}}, object{"listedBy": ex + "register"}),
		"a typed value object": signedDoc(object{"born": object{"@id": ex + "born", "@type": "http://www.w3.org/2001/XMLSchema#date"}},
			subject(object{"born": object{"@type": "http://www.w3.org/2001/XMLSchema#date", "@value": "2000-01-01"}})),
		"a value object with nothing but a value": signedDoc(object{"a": ex + "a"}, subject(object{"a": object{"@value": "1"}})),
		"their own term for a schema.org IRI":     signedDoc(object{"fullName": "https://schema.org/name"}, subject(object{"fullName": "Jane"})),
		"two terms for one IRI":                   signedDoc(object{"a": ex + "a", "b": ex + "a"}, subject(object{"b": "1"})),
		"an id a prefix covers":                   signedDoc(object{"ex": object{"@id": ex, "@prefix": true}, "knows": object{"@id": "https://schema.org/knows", "@type": "@id"}}, subject(object{"knows": ex + "someone"})),
		"a type a prefix covers":                  signedDoc(object{"ex": object{"@id": ex, "@prefix": true}}, object{"type": []interface{}{"VerifiableCredential", ex + "Degree"}}),
		"@index":                                  signedDoc(object{"a": ex + "a"}, subject(object{"a": object{"@index": "n", "@value": "1"}})),
		"@nest":                                   signedDoc(object{"a": ex + "a"}, subject(object{"@nest": object{"a": "1"}})),
		"a context of the subject's own":          signedDoc(object{}, subject(object{"@context": object{"a": ex + "a"}, "a": "1"})),
		"a null in a list":                        signedDoc(object{"a": ex + "a"}, subject(object{"a": []interface{}{"1", nil}})),
		"a JSON array":                            signedDoc(object{"a": object{"@id": ex + "a", "@type": "@json"}}, subject(object{"a": []interface{}{float64(1)}})),
		"the name of the document in a language":  signedDoc(object{"name_vi": object{"@id": "https://schema.org/name", "@language": "vi"}}, object{"name": "A degree", "name_vi": "Bằng cử nhân"}),
		"their own name for the issuer":           signedDoc(object{"fullName": "https://schema.org/name"}, object{"issuer": object{"id": "did:example:issuer", "fullName": "A university"}}),
	} {
		if err := CheckSigned(doc, signedRules, processor.JSONLDOptions{}); err != nil {
			t.Errorf("%s: CheckSigned = %v", name, err)
		}
		if passes[name] {
			continue
		}
		if err := Check(doc, signedRules, processor.JSONLDOptions{}); !errors.Is(err, processor.ErrNotCompactedForm) {
			t.Errorf("%s: Check = %v, want ErrNotCompactedForm", name, err)
		}
	}
}

// What a reader takes by name must be there under its name, however the signer
// hid it.
func TestCheckSigned_WhatAReaderTakesByName(t *testing.T) {
	const status = "https://www.w3.org/ns/credentials/status#"
	expired := object{"@type": "http://www.w3.org/2001/XMLSchema#dateTime", "@value": "2020-01-01T00:00:00Z"}
	entry := func(with object) object {
		e := object{"type": "BitstringStatusListEntry", "statusPurpose": "revocation", "statusListIndex": "1", "statusListCredential": "https://example.org/l"}
		for k, v := range with {
			if e[k] = v; v == nil {
				delete(e, k)
			}
		}
		return object{"credentialStatus": e}
	}
	if err := CheckSigned(signedDoc(object{}, entry(nil)), signedRules, processor.JSONLDOptions{}); err != nil {
		t.Fatalf("a plain status entry: %v", err)
	}
	for name, tc := range map[string]struct {
		doc  object
		path string
	}{
		"validUntil as an IRI":            {signedDoc(object{}, object{vcdmTerms + "validUntil": expired}), "validUntil"},
		"validUntil as an alias":          {signedDoc(object{"until": object{"@id": vcdmTerms + "validUntil", "@type": "http://www.w3.org/2001/XMLSchema#dateTime"}}, object{"until": "2020-01-01T00:00:00Z"}), "validUntil"},
		"validUntil under @nest":          {signedDoc(object{}, object{"@nest": object{"validUntil": "2020-01-01T00:00:00Z"}}), "validUntil"},
		"credentialStatus as an IRI":      {signedDoc(object{}, object{vcdmTerms + "credentialStatus": object{"id": "urn:example:1"}}), "credentialStatus"},
		"a second subject as an IRI":      {signedDoc(object{}, object{vcdmTerms + "credentialSubject": object{"id": "did:example:another"}}), "credentialSubject"},
		"the id of a subject as an alias": {signedDoc(object{"uid": "@id"}, object{"credentialSubject": object{"uid": "did:example:subject"}}), "credentialSubject"},
		"a subject that is a value":       {signedDoc(object{}, object{"credentialSubject": object{"@value": "x"}}), "credentialSubject"},
		"a subject in a @set":             {signedDoc(object{"a": "https://example.org/a"}, object{"credentialSubject": object{"@set": []interface{}{object{"a": "1"}}}}), "credentialSubject"},
		// The terms of the type come with its name, so the others lose theirs too.
		"the type as an IRI":                       {signedDoc(object{}, object{"type": []interface{}{vcdmTerms + "VerifiableCredential"}}), "issuer"},
		"a further type as an IRI":                 {signedDoc(object{}, object{"type": []interface{}{"VerifiableCredential", status + "BitstringStatusListCredential"}}), "type"},
		"a member of the status as an IRI":         {signedDoc(object{}, entry(object{"statusPurpose": nil, status + "statusPurpose": "revocation"})), "credentialStatus.statusPurpose"},
		"relatedResource under @nest":              {signedDoc(object{}, object{"@nest": object{"relatedResource": object{"id": "https://example.org/r", "digestMultibase": "uEi"}}}), "relatedResource"},
		"a second relatedResource under @nest":     {signedDoc(object{}, object{"relatedResource": object{"id": "https://example.org/r", "digestMultibase": "uEi"}, "@nest": object{"relatedResource": object{"id": "https://example.org/s"}}}), "relatedResource"},
		"a schema under @nest":                     {signedDoc(object{}, object{"@nest": object{"credentialSchema": object{"id": "https://example.org/s", "type": "JsonSchema"}}}), "credentialSchema"},
		"a subject in a @list":                     {signedDoc(object{"a": "https://example.org/a"}, object{"credentialSubject": object{"@list": []interface{}{object{"a": "1"}}}}), "credentialSubject"},
		"a subject in a @graph":                    {signedDoc(object{"a": "https://example.org/a"}, object{"credentialSubject": object{"@graph": []interface{}{object{"a": "1"}}}}), "credentialSubject"},
		"another term of the data model as an IRI": {signedDoc(object{}, object{vcdmTerms + "unheardOf": "x"}), vcdmTerms + "unheardOf"},
	} {
		err := CheckSigned(tc.doc, signedRules, processor.JSONLDOptions{})
		if !errors.Is(err, processor.ErrNotCompactedForm) || !strings.Contains(err.Error(), `"`+tc.path+`"`) {
			t.Errorf("%s: err = %v, want ErrNotCompactedForm at %s", name, err, tc.path)
		}
		if err := Check(tc.doc, signedRules, processor.JSONLDOptions{}); !errors.Is(err, processor.ErrNotCompactedForm) {
			t.Errorf("%s: Check = %v, but CheckSigned refuses it", name, err)
		}
	}
}

func TestCheckSigned_TakesTheLimits(t *testing.T) {
	if err := CheckSigned(signedDoc(object{}, nil), signedRules, processor.JSONLDOptions{JSONLDLimits: processor.JSONLDLimits{MaxValues: 1}}); !errors.Is(err, processor.ErrTooManyValues) {
		t.Errorf("err = %v, want ErrTooManyValues", err)
	}
}

// A presentation holds its credentials by number: one written under another
// name is one a reader by name does not see.
func TestCheckSigned_TheNumberOfCarriedCredentials(t *testing.T) {
	carried := func(id string) object {
		return object{"@context": []interface{}{vcdmV2}, "id": id, "type": []interface{}{"VerifiableCredential"}, "issuer": "did:example:issuer", "credentialSubject": object{"id": "did:example:subject"}}
	}
	doc := object{"@context": []interface{}{vcdmV2}, "type": []interface{}{"VerifiablePresentation"}, "verifiableCredential": []interface{}{carried("urn:example:1")}}
	rules := Rules{Nodes: []string{"holder"}, Counts: []string{"verifiableCredential"}}
	if err := CheckSigned(doc, rules, processor.JSONLDOptions{}); err != nil {
		t.Fatal(err)
	}
	doc["@nest"] = object{"verifiableCredential": []interface{}{carried("urn:example:2")}}
	if err := CheckSigned(doc, rules, processor.JSONLDOptions{}); !errors.Is(err, processor.ErrNotCompactedForm) || !strings.Contains(err.Error(), "verifiableCredential") {
		t.Fatalf("err = %v, want ErrNotCompactedForm naming verifiableCredential", err)
	}
}

// No context defines the dates of a presentation (an SDK extension) there, so
// the known form names one by its IRI, wherever the holder wrote it. Were that
// not looked for, an expired presentation would verify as one without a date.
func TestCheckSigned_TheDatesOfAPresentation(t *testing.T) {
	const date, past = "http://www.w3.org/2001/XMLSchema#dateTime", "2020-01-01T00:00:00Z"
	rules := Rules{OwnSingle: [][]string{{"validFrom", "issuanceDate"}, {"validUntil", "expirationDate"}}, Nodes: []string{"holder"}, Counts: []string{"verifiableCredential"}, Members: []string{"confidenceMethod", "termsOfUse"}}
	until := func(term string) object { return object{term: object{"@id": vcdmTerms + "validUntil", "@type": date}} }
	doc := func(terms object, with object) object {
		d := object{"@context": []interface{}{vcdmV2, terms}, "type": []interface{}{"VerifiablePresentation"}, "holder": "did:example:holder"}
		for k, v := range with {
			d[k] = v
		}
		return d
	}
	// With undefined-terms/v2 last, validUntil is a term of its vocabulary here.
	undefined := func(with object) object {
		d := doc(object{}, with)
		d["@context"] = []interface{}{vcdmV2, "https://www.w3.org/ns/credentials/undefined-terms/v2"}
		return d
	}
	for name, d := range map[string]object{
		"under its name, undefined":           undefined(object{"validUntil": past}),
		"under its name":                      doc(until("validUntil"), object{"validUntil": past}),
		"as the date of VC 1.1 it stands for": doc(object{"validUntil": object{"@id": vcdmTerms + "expirationDate", "@type": date}}, object{"validUntil": past}),
		"a term of the holder's own":          doc(object{"validUntil": "https://example.org/validUntil"}, object{"validUntil": past}),
		"an extension as a VCDM IRI":          doc(object{}, object{vcdmTerms + "unheardOf": "x"}),
		"an extension that is a VCDM term":    doc(object{"confidenceMethod": object{"@id": vcdmTerms + "confidenceMethod", "@type": "@id"}}, object{"confidenceMethod": []interface{}{object{"id": "urn:example:1"}, object{"id": "urn:example:2"}}}),
		"two values of an own member":         doc(object{"a": "https://example.org/a"}, object{"a": []interface{}{"1", "2"}}),
	} {
		if err := CheckSigned(d, rules, processor.JSONLDOptions{}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct {
		doc  object
		path string
	}{
		"as an IRI":         {doc(object{}, object{vcdmTerms + "validUntil": object{"@type": date, "@value": past}}), "validUntil"},
		"as an alias":       {doc(until("until"), object{"until": past}), "validUntil"},
		"under @nest":       {doc(until("validUntil"), object{"@nest": object{"validUntil": past}}), "validUntil"},
		"beside its alias":  {doc(object{"validUntil": object{"@id": vcdmTerms + "validUntil", "@type": date}, "until": object{"@id": vcdmTerms + "validUntil", "@type": date}}, object{"validUntil": "2099-01-01T00:00:00Z", "until": past}), "validUntil"},
		"as the other date": {doc(object{"validFrom": object{"@id": vcdmTerms + "expirationDate", "@type": date}}, object{"validFrom": past}), "expirationDate"},
		"beside its IRI":    {undefined(object{"validUntil": "2099-01-01T00:00:00Z", vcdmTerms + "validUntil": object{"@type": date, "@value": past}}), "validUntil"},
		// undefined-terms/v2 gives validUntil a meaning, and the known form names
		// it: the holder's alias for that meaning hides it from a reader by name.
		"as an alias of the term undefined-terms/v2 gives it": {func() object {
			d := undefined(object{"until": past})
			d["@context"] = []interface{}{vcdmV2, object{"until": "https://www.w3.org/ns/credentials/undefined-term#validUntil"}, "https://www.w3.org/ns/credentials/undefined-terms/v2"}
			return d
		}(), "validUntil"},
		"an extension that is a VCDM term, under another name": {doc(object{"cm": object{"@id": vcdmTerms + "confidenceMethod", "@type": "@id"}}, object{"cm": object{"id": "urn:example:1"}}), "confidenceMethod"},
		"a holder that is a string, as an IRI":                 {doc(object{}, object{vcdmTerms + "holder": "did:example:another"}), "holder"},
		"a credential that is no graph, as an IRI":             {doc(object{}, object{vcdmTerms + "verifiableCredential": object{"id": "urn:example:1"}}), "verifiableCredential"},
	} {
		err := CheckSigned(tc.doc, rules, processor.JSONLDOptions{})
		if !errors.Is(err, processor.ErrNotCompactedForm) || !strings.Contains(err.Error(), `"`+tc.path+`"`) {
			t.Errorf("%s: err = %v, want ErrNotCompactedForm at %s", name, err, tc.path)
		}
		if err := Check(tc.doc, rules, processor.JSONLDOptions{}); !errors.Is(err, processor.ErrNotCompactedForm) {
			t.Errorf("%s: Check = %v, but CheckSigned refuses it", name, err)
		}
	}
}

// A carried credential is judged against its own contexts when it is
// verified, by Check and CheckSigned alike, so a VC Data Model IRI the
// presentation's context cannot name inside it is not the presentation's.
func TestCheckSigned_LeavesCarriedCredentialsToTheirOwnCheck(t *testing.T) {
	rules := Rules{Counts: []string{"verifiableCredential"}, NamedVCDMTerms: true}
	doc := object{
		"@context": []interface{}{vcdmV2}, "type": []interface{}{"VerifiablePresentation"},
		"verifiableCredential": []interface{}{object{
			"@context": []interface{}{vcdmV2}, "type": []interface{}{"VerifiableCredential"}, "issuer": "did:example:issuer",
			"credentialSubject": object{"id": "did:example:subject"}, vcdmTerms + "unheardOf": "x",
		}},
	}
	if err := CheckSigned(doc, rules, processor.JSONLDOptions{}); err != nil {
		t.Errorf("CheckSigned = %v", err)
	}
	if err := Check(doc, rules, processor.JSONLDOptions{}); err != nil {
		t.Errorf("Check = %v", err)
	}
}
