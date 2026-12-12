package vcdm_test

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/jose"
)

type object = map[string]interface{}

func credentialV2(with object) object {
	doc := object{
		"@context":          []interface{}{vcdm.ContextV2},
		"type":              []interface{}{"VerifiableCredential"},
		"issuer":            "did:example:issuer",
		"credentialSubject": object{"id": "did:example:subject"},
	}
	maps.Copy(doc, with)
	return doc
}

func credentialV1(with object) object {
	doc := credentialV2(object{"@context": []interface{}{vcdm.ContextV1}, "issuanceDate": "2026-01-01T00:00:00Z"})
	maps.Copy(doc, with)
	return doc
}

// without returns doc minus the named members.
func without(doc object, names ...string) object {
	for _, n := range names {
		delete(doc, n)
	}
	return doc
}

type conformCase struct {
	name string
	doc  object
	opts vcdm.Options
	want string // the member the refusal names; empty: conforms
}

func runConformCases(t *testing.T, check func(object, vcdm.Options) error, cases []conformCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := check(tc.doc, tc.opts)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("refused a conforming document: %v", err)
				}
				return
			}
			if !errors.Is(err, vcdm.ErrNonConformingDocument) || !errors.Is(err, jose.ErrMalformed) {
				t.Fatalf("err = %v, want one that wraps ErrNonConformingDocument and jose.ErrMalformed", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to name %q", err, tc.want)
			}
		})
	}
}

// The rules of VC Data Model 2.0 the W3C suite inputs leave out or cover
// once: §4.3 to §4.11, §5.3 and §11.1. Each expectation is the section's MUST.
func TestCheckCredential_V2(t *testing.T) {
	sign := vcdm.Options{Sign: true}
	runConformCases(t, vcdm.CheckCredential, []conformCase{
		{name: "the least a credential holds", doc: credentialV2(nil)},

		{name: "no @context", doc: without(credentialV2(nil), "@context"), want: "@context"},
		{name: "another context first", doc: credentialV2(object{"@context": []interface{}{"https://example.org/ctx", vcdm.ContextV2}}), want: "@context"},
		{name: "a number among the contexts", doc: credentialV2(object{"@context": []interface{}{vcdm.ContextV2, float64(1)}}), want: "@context[1]"},
		{name: "a context that is no URL", doc: credentialV2(object{"@context": []interface{}{vcdm.ContextV2, "not a url"}}), want: "@context[1]"},
		{name: "an inline context", doc: credentialV2(object{"@context": []interface{}{vcdm.ContextV2, object{"ex": "https://example.org/#"}}})},
		// §5.2 puts undefined-terms/v2 last only when the other contexts leave
		// a term undefined, which no rule by name can see (internal/jsonldform).
		{name: "undefined-terms before another context", doc: credentialV2(object{"@context": []interface{}{vcdm.ContextV2, vcdm.ContextUndefinedTermsV2, "https://example.org/ctx"}})},

		{name: "id that is no URL", doc: credentialV2(object{"id": "not a url"}), want: "id"},
		// The data model bounds no URL; the size of the document is its caller's.
		{name: "id longer than 8 KiB", doc: credentialV2(object{"id": "https://example.org/" + strings.Repeat("a", 9<<10)})},
		{name: "id with a host past 255 bytes", doc: credentialV2(object{"id": "https://" + strings.Repeat("a", 256) + "/"}), want: "id"},
		{name: "two ids", doc: credentialV2(object{"id": []interface{}{"urn:uuid:a", "urn:uuid:b"}}), want: "id"},
		{name: "subject id that is no URL", doc: credentialV2(object{"credentialSubject": object{"id": "not a url"}}), want: "credentialSubject.id"},

		{name: "empty type string", doc: credentialV2(object{"type": []interface{}{"VerifiableCredential", ""}}), want: "type"},
		{name: "type without VerifiableCredential", doc: credentialV2(object{"type": []interface{}{"AlumniCredential"}}), want: "VerifiableCredential"},
		{name: "no type", doc: without(credentialV2(nil), "type"), want: "type"},

		{name: "no issuer", doc: without(credentialV2(nil), "issuer"), want: "issuer"},
		{name: "issuer object without id", doc: credentialV2(object{"issuer": object{"name": "Example"}}), want: "issuer"},
		{name: "issuer that is no URL", doc: credentialV2(object{"issuer": "not a url"}), want: "issuer"},
		{name: "issuer a number", doc: credentialV2(object{"issuer": float64(1)}), want: "issuer"},

		{name: "no credentialSubject", doc: without(credentialV2(nil), "credentialSubject"), want: "credentialSubject"},
		{name: "empty subject", doc: credentialV2(object{"credentialSubject": object{}}), want: "credentialSubject"},
		{name: "empty subject list", doc: credentialV2(object{"credentialSubject": []interface{}{}}), want: "credentialSubject"},
		// The W3C suite's valid inputs are subjects holding only an id
		// (credential-ok.json); it refuses the empty object alone.
		{name: "subject holding only its id", doc: credentialV2(object{"credentialSubject": object{"id": "did:example:s"}})},
		{name: "a string among subjects", doc: credentialV2(object{"credentialSubject": []interface{}{object{"id": "did:example:s"}, "x"}}), want: "credentialSubject[1]"},

		// §4.9: a dateTimeStamp, which has a time zone. A verifier reads a
		// date without one as UTC (§5.8), so only signing refuses it.
		{name: "validFrom without a zone, signing", doc: credentialV2(object{"validFrom": "2026-01-01T00:00:00"}), opts: sign, want: "validFrom"},
		{name: "validFrom without a zone, verifying", doc: credentialV2(object{"validFrom": "2026-01-01T00:00:00"})},
		{name: "validFrom a number", doc: credentialV2(object{"validFrom": float64(1767225600)}), want: "validFrom"},
		{name: "validUntil a date only", doc: credentialV2(object{"validUntil": "2026-01-01"}), want: "validUntil"},
		{name: "validFrom after validUntil", doc: credentialV2(object{"validFrom": "2027-01-01T00:00:00Z", "validUntil": "2026-01-01T00:00:00Z"}), want: "validFrom"},
		{name: "validFrom equal to validUntil", doc: credentialV2(object{"validFrom": "2026-01-01T00:00:00Z", "validUntil": "2026-01-01T00:00:00Z"}), opts: sign},
		// Past the years int64 nanoseconds hold (2262): still ordered.
		{name: "validFrom in 9999 after validUntil", doc: credentialV2(object{"validFrom": "9999-01-01T00:00:00Z", "validUntil": "2030-01-01T00:00:00Z"}), want: "validFrom"},
		{name: "validUntil in 9999", doc: credentialV2(object{"validFrom": "2030-01-01T00:00:00Z", "validUntil": "9999-01-01T00:00:00Z"})},
		// issuanceDate is VCDM 1.1's; no rule of 2.0 reads it by name.
		{name: "issuanceDate that is no date", doc: credentialV2(object{"issuanceDate": "tomorrow"})},
		// The same instant in two zones.
		{name: "validFrom before validUntil across zones", doc: credentialV2(object{"validFrom": "2026-01-01T07:00:00+07:00", "validUntil": "2026-01-01T00:30:00Z"}), opts: sign},

		{name: "credentialStatus without type", doc: credentialV2(object{"credentialStatus": object{"id": "https://example.org/status/1"}}), want: "credentialStatus"},
		{name: "credentialStatus without id", doc: credentialV2(object{"credentialStatus": object{"type": "BitstringStatusListEntry"}})},
		{name: "credentialStatus id that is no URL", doc: credentialV2(object{"credentialStatus": object{"id": "not a url", "type": "BitstringStatusListEntry"}}), want: "credentialStatus.id"},
		{name: "second credentialStatus without type", doc: credentialV2(object{"credentialStatus": []interface{}{
			object{"type": "BitstringStatusListEntry"}, object{"id": "https://example.org/status/2"}}}), want: "credentialStatus[1]"},
		{name: "credentialSchema without id", doc: credentialV2(object{"credentialSchema": object{"type": "JsonSchema"}}), want: "credentialSchema"},
		{name: "credentialSchema without type", doc: credentialV2(object{"credentialSchema": object{"id": "https://example.org/schema.json"}}), want: "credentialSchema"},
		{name: "credentialSchema a string", doc: credentialV2(object{"credentialSchema": "https://example.org/schema.json"}), want: "credentialSchema"},
		{name: "evidence without type", doc: credentialV2(object{"evidence": []interface{}{object{"id": "https://example.org/evidence/1"}}}), want: "evidence[0]"},
		{name: "empty evidence list", doc: credentialV2(object{"evidence": []interface{}{}}), want: "evidence"},
		{name: "termsOfUse without type", doc: credentialV2(object{"termsOfUse": object{"id": "https://example.org/terms"}}), want: "termsOfUse"},
		{name: "refreshService without type", doc: credentialV2(object{"refreshService": object{"id": "https://example.org/refresh"}}), want: "refreshService"},
		{name: "renderMethod without type", doc: credentialV2(object{"renderMethod": object{"id": "https://example.org/render"}}), want: "renderMethod"},
		{name: "confidenceMethod without type", doc: credentialV2(object{"confidenceMethod": object{"id": "https://example.org/confidence"}}), want: "confidenceMethod"},
		// §5.10 binds "the value associated with the reserved property"
		// wherever it is used; confidenceMethod speaks of a property "in or
		// of" a credential.
		{name: "confidenceMethod without type in a subject", doc: credentialV2(object{"credentialSubject": object{
			"id": "did:example:s", "confidenceMethod": object{"id": "https://example.org/confidence"}}}), want: "credentialSubject.confidenceMethod"},
		{name: "confidenceMethod with a type in a subject", doc: credentialV2(object{"credentialSubject": []interface{}{object{
			"id": "did:example:s", "confidenceMethod": object{"type": "ExampleConfidenceMethod"}}}})},

		{name: "name a string", doc: credentialV2(object{"name": "Degree"})},
		{name: "name in two languages", doc: credentialV2(object{"name": []interface{}{
			object{"@value": "Degree", "@language": "en"}, object{"@value": "شهادة", "@language": "ar", "@direction": "rtl"}}})},
		{name: "name a number", doc: credentialV2(object{"name": float64(1)}), want: "name"},
		// §4.6: "a string or a language value object"; §11.1 lets an array
		// hold language value objects.
		{name: "name a list of strings", doc: credentialV2(object{"name": []interface{}{"Degree", "Diplôme"}}), want: "name"},
		// JSON-LD 1.1 §9.5: "MUST have the lexical form described in [BCP47],
		// or be null".
		{name: "name with a null language", doc: credentialV2(object{"name": object{"@value": "Degree", "@language": nil}})},
		{name: "name an empty list", doc: credentialV2(object{"name": []interface{}{}}), want: "name"},
		{name: "description without @value", doc: credentialV2(object{"description": object{"@language": "en"}}), want: "description"},
		{name: "description with an unknown key", doc: credentialV2(object{"description": object{"@value": "x", "@type": "xsd:string"}}), want: "description"},
		{name: "description with a bad direction", doc: credentialV2(object{"description": object{"@value": "x", "@direction": "up"}}), want: "description"},
		{name: "description with a numeric language", doc: credentialV2(object{"description": object{"@value": "x", "@language": float64(1)}}), want: "description"},
		{name: "issuer name a number", doc: credentialV2(object{"issuer": object{"id": "did:example:issuer", "name": float64(1)}}), want: "issuer.name"},

		{name: "relatedResource with a digest", doc: credentialV2(object{"relatedResource": []interface{}{
			object{"id": "https://example.org/a.png", "digestSRI": "sha384-x"}, object{"id": "https://example.org/b.png", "digestMultibase": "uEiA"}}})},
		{name: "relatedResource without id", doc: credentialV2(object{"relatedResource": object{"digestSRI": "sha384-x"}}), want: "relatedResource"},
		{name: "relatedResource id that is no URL", doc: credentialV2(object{"relatedResource": object{"id": "not a url", "digestSRI": "sha384-x"}}), want: "relatedResource.id"},
		{name: "relatedResource without a digest", doc: credentialV2(object{"relatedResource": object{"id": "https://example.org/a.png"}}), want: "relatedResource"},
		// §5.3: "at least a digestSRI or a digestMultibase value"; Data
		// Integrity 1.0 §2.6 lets digestMultibase be a list of strings.
		{name: "relatedResource with two digests in a list", doc: credentialV2(object{"relatedResource": object{"id": "https://example.org/a.png", "digestMultibase": []interface{}{"uEiA", "uEiB"}}})},
		{name: "relatedResource with a null digest", doc: credentialV2(object{"relatedResource": object{"id": "https://example.org/a.png", "digestSRI": nil}}), want: "relatedResource.digestSRI"},
		{name: "relatedResource with an empty digest", doc: credentialV2(object{"relatedResource": object{"id": "https://example.org/a.png", "digestMultibase": ""}}), want: "relatedResource.digestMultibase"},
		{name: "relatedResource with an empty digest list", doc: credentialV2(object{"relatedResource": object{"id": "https://example.org/a.png", "digestMultibase": []interface{}{}}}), want: "relatedResource.digestMultibase"},
		{name: "relatedResource with a number in a digest list", doc: credentialV2(object{"relatedResource": object{"id": "https://example.org/a.png", "digestMultibase": []interface{}{"uEiA", float64(1)}}}), want: "relatedResource.digestMultibase"},
		{name: "relatedResource with one digest of another type", doc: credentialV2(object{"relatedResource": object{"id": "https://example.org/a.png", "digestSRI": "sha384-x", "digestMultibase": float64(12)}}), want: "relatedResource.digestMultibase"},
		{name: "relatedResource with a repeated id", doc: credentialV2(object{"relatedResource": []interface{}{
			object{"id": "https://example.org/a.png", "digestSRI": "sha384-x"}, object{"id": "https://example.org/a.png", "digestSRI": "sha384-y"}}}), want: "relatedResource[1]"},
	})
}

// VC Data Model 1.1: §4.1 to §4.9 and §5.4 to §5.6.
func TestCheckCredential_V1(t *testing.T) {
	runConformCases(t, vcdm.CheckCredential, []conformCase{
		{name: "the least a credential holds", doc: credentialV1(nil), opts: vcdm.Options{Sign: true}},

		{name: "no issuanceDate", doc: without(credentialV1(nil), "issuanceDate"), want: "issuanceDate"},
		{name: "no issuanceDate, validFrom instead", doc: without(credentialV1(object{"validFrom": "2026-01-01T00:00:00Z"}), "issuanceDate"), want: "issuanceDate"},
		// XML Schema dateTime: the time zone is optional (VCDM 1.1 §4.6).
		{name: "issuanceDate without a zone, signing", doc: credentialV1(object{"issuanceDate": "2026-01-01T00:00:00"}), opts: vcdm.Options{Sign: true}},
		{name: "issuanceDate a date only", doc: credentialV1(object{"issuanceDate": "2026-01-01"}), want: "issuanceDate"},
		{name: "expirationDate not a date", doc: credentialV1(object{"expirationDate": "tomorrow"}), want: "VC Data Model 1.1 §4.8"},
		{name: "issuanceDate a number", doc: credentialV1(object{"issuanceDate": float64(1767225600)}), want: "VC Data Model 1.1 §4.6"},
		// validFrom is VCDM 2.0's; no rule of 1.1 reads it.
		{name: "validFrom that is no date", doc: credentialV1(object{"validFrom": "tomorrow"})},
		// 1.1 states no order between the two dates.
		{name: "expirationDate before issuanceDate", doc: credentialV1(object{"expirationDate": "2020-01-01T00:00:00Z"})},

		{name: "no issuer", doc: without(credentialV1(nil), "issuer"), want: "issuer"},
		{name: "issuer object without id", doc: credentialV1(object{"issuer": object{"name": "Example"}}), want: "issuer"},

		{name: "credentialStatus without id", doc: credentialV1(object{"credentialStatus": object{"type": "StatusList2021Entry"}}), want: "credentialStatus"},
		{name: "credentialStatus without type", doc: credentialV1(object{"credentialStatus": object{"id": "https://example.org/status/1"}}), want: "credentialStatus"},
		{name: "credentialStatus with both", doc: credentialV1(object{"credentialStatus": object{"id": "https://example.org/status/1", "type": "StatusList2021Entry"}})},
		{name: "credentialSchema without id", doc: credentialV1(object{"credentialSchema": object{"type": "JsonSchemaValidator2018"}}), want: "credentialSchema"},
		{name: "refreshService without id", doc: credentialV1(object{"refreshService": object{"type": "ManualRefreshService2018"}}), want: "refreshService"},
		{name: "termsOfUse without type", doc: credentialV1(object{"termsOfUse": object{"id": "https://example.org/terms"}}), want: "termsOfUse"},
		{name: "termsOfUse without id", doc: credentialV1(object{"termsOfUse": object{"type": "IssuerPolicy"}})},
		{name: "evidence without type", doc: credentialV1(object{"evidence": object{"id": "https://example.org/evidence/1"}}), want: "evidence"},

		// name, description, relatedResource, renderMethod and
		// confidenceMethod are 2.0's, on the credential and on a subject.
		{name: "renderMethod without type in a subject", doc: credentialV1(object{"credentialSubject": object{
			"id": "did:example:s", "renderMethod": object{"id": "https://example.org/render"}}})},
		{name: "name a number", doc: credentialV1(object{"name": float64(1)})},
		{name: "relatedResource without id", doc: credentialV1(object{"relatedResource": object{}})},
		{name: "renderMethod without type", doc: credentialV1(object{"renderMethod": object{}})},
	})
}

func presentation(context string, with object) object {
	doc := object{"@context": []interface{}{context}, "type": []interface{}{"VerifiablePresentation"}}
	maps.Copy(doc, with)
	return doc
}

// VC Data Model 2.0 §4.3 to §4.5, §4.13, §5.4, §5.5; 1.1 §4.1 to §4.3, §5.6.
func TestCheckPresentation(t *testing.T) {
	v2, v1 := vcdm.ContextV2, vcdm.ContextV1
	runConformCases(t, vcdm.CheckPresentation, []conformCase{
		{name: "2.0: the least a presentation holds", doc: presentation(v2, nil)},
		{name: "1.1: the least a presentation holds", doc: presentation(v1, nil)},
		{name: "no @context", doc: without(presentation(v2, nil), "@context"), want: "@context"},
		{name: "2.0: id that is no URL", doc: presentation(v2, object{"id": "not a url"}), want: "id"},
		{name: "1.1: id that is no URL", doc: presentation(v1, object{"id": "not a url"}), want: "id"},
		{name: "type without VerifiablePresentation", doc: presentation(v2, object{"type": []interface{}{"VerifiableCredential"}}), want: "VerifiablePresentation"},
		{name: "no type", doc: without(presentation(v2, nil), "type"), want: "type"},

		{name: "2.0: holder a URL", doc: presentation(v2, object{"holder": "did:example:holder"})},
		{name: "2.0: holder an object with an id", doc: presentation(v2, object{"holder": object{"id": "did:example:holder"}})},
		{name: "2.0: holder that is no URL", doc: presentation(v2, object{"holder": "not a url"}), want: "holder"},
		{name: "2.0: holder object without id", doc: presentation(v2, object{"holder": object{"name": "Alice"}}), want: "holder"},
		// VCDM 1.1 §4.10 says what holder "is expected to be" and binds nothing.
		{name: "1.1: holder that is no URL", doc: presentation(v1, object{"holder": "not a url"})},

		{name: "2.0: termsOfUse without type", doc: presentation(v2, object{"termsOfUse": object{"id": "https://example.org/terms"}}), want: "termsOfUse"},
		{name: "1.1: termsOfUse without type", doc: presentation(v1, object{"termsOfUse": object{"id": "https://example.org/terms"}}), want: "termsOfUse"},
		{name: "2.0: refreshService without type", doc: presentation(v2, object{"refreshService": object{"id": "https://example.org/refresh"}}), want: "refreshService"},
		{name: "2.0: refreshService with a type", doc: presentation(v2, object{"refreshService": object{"type": "VerifiableCredentialRefreshService2021"}})},
		// §5.10 does not say on which objects the reserved properties sit; the
		// SDK holds them on a presentation too.
		{name: "2.0: confidenceMethod without type", doc: presentation(v2, object{"confidenceMethod": object{"id": "https://example.org/confidence"}}), want: "confidenceMethod"},
		{name: "1.1: confidenceMethod without type", doc: presentation(v1, object{"confidenceMethod": object{"id": "https://example.org/confidence"}})},
	})
}

// XML Schema 1.1 Part 2 §5.4: a year the processor does not support "must
// not be treated as invalid". The SDK cannot read it, and says so without
// calling the document non-conforming.
func TestCheckCredential_UnsupportedYear(t *testing.T) {
	for _, date := range []string{"10000-01-01T00:00:00Z", "-0001-01-01T00:00:00Z"} {
		err := vcdm.CheckCredential(credentialV2(object{"validUntil": date}), vcdm.Options{})
		if !errors.Is(err, vcdm.ErrUnsupportedYear) {
			t.Errorf("%s: err = %v, want ErrUnsupportedYear", date, err)
		}
		if errors.Is(err, vcdm.ErrNonConformingDocument) || errors.Is(err, jose.ErrMalformed) {
			t.Errorf("%s: err = %v, must not call the document non-conforming or malformed", date, err)
		}
	}
	// The unsupported year is reported only when nothing else is wrong: the
	// other date, a member checked after the dates in the text, a missing one.
	for name, doc := range map[string]object{
		"another date":     credentialV2(object{"validFrom": "10000-01-01T00:00:00Z", "validUntil": "tomorrow"}),
		"another member":   credentialV2(object{"validUntil": "10000-01-01T00:00:00Z", "relatedResource": object{}}),
		"no issuanceDate":  without(credentialV1(object{"expirationDate": "10000-01-01T00:00:00Z"}), "issuanceDate"),
		"another 1.1 date": credentialV1(object{"issuanceDate": "10000-01-01T00:00:00Z", "expirationDate": "tomorrow"}),
	} {
		if err := vcdm.CheckCredential(doc, vcdm.Options{}); !errors.Is(err, vcdm.ErrNonConformingDocument) {
			t.Errorf("%s: err = %v, want ErrNonConformingDocument", name, err)
		}
	}
	// February 30 is no date-time of XML Schema: that one is the document's.
	err := vcdm.CheckCredential(credentialV2(object{"validUntil": "2026-02-30T00:00:00Z"}), vcdm.Options{})
	if !errors.Is(err, vcdm.ErrNonConformingDocument) {
		t.Errorf("February 30: err = %v, want ErrNonConformingDocument", err)
	}
}

// A refusal quotes the value it refuses, clipped: the text goes to logs.
func TestCheckCredential_ErrorTextIsBounded(t *testing.T) {
	long := "2027-01-01T00:00:00." + strings.Repeat("0", 1<<20) + "Z"
	err := vcdm.CheckCredential(credentialV2(object{"validFrom": long, "validUntil": "2026-01-01T00:00:00Z"}), vcdm.Options{})
	if !errors.Is(err, vcdm.ErrNonConformingDocument) {
		t.Fatalf("err = %v, want ErrNonConformingDocument", err)
	}
	if n := len(err.Error()); n > 1024 {
		t.Errorf("error text is %d bytes, want at most 1024", n)
	}
}
