package vc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

// The digests of the bytes "good", from openssl dgst.
const (
	goodSRI       = "sha384-w/3ZqVJ6tDRolbwMeN5KgbVrhGR5rqZPS4ix7+dF1s2baxP5JgOAi2sulngCwQxO"
	goodMultibase = "uEiB3DmB2JNaJJlymxEiE0IB9mwVNI8RzwQbHK-neCLc3bA"
	// A blake2b-256 multihash, of an algorithm this SDK does not compute.
	unknownMultibase = "uoOQCIDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw"

	templateURL = "https://t.example/a"
	methodURL   = "https://r.example/m"
)

// urlFetcher answers each URL with its bytes.
type urlFetcher map[string]string

func (f urlFetcher) Fetch(_ context.Context, ref TemplateReference) ([]byte, error) {
	data, ok := f[ref.ID]
	if !ok {
		return nil, fmt.Errorf("unexpected URL %q", ref.ID)
	}
	return []byte(data), nil
}

// renderCredentials returns a credential with members, once signed over its RDF
// and accepted by Verify, and once without a proof, as a JOSE payload is.
func renderCredentials(t *testing.T, members string) map[string]CredentialData {
	t.Helper()
	const issuer = "did:example:issuer"
	document := `{"@context": ["https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"],
		"type": ["VerifiableCredential"], "issuer": "` + issuer + `", ` + members + `}`
	plain := parseRenderMethodsInput(t, document)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	method, err := verificationmethod.NewP256VM(issuer, "key-1", &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	signed := jsonmap.JSONMap(parseRenderMethodsInput(t, document))
	if err := signed.AddECDSAProof(provider, issuer+"#key-1", "assertionMethod"); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := ParseCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	resolver := verificationmethod.NewStaticResolver(verificationmethod.NewDIDDocument(issuer, method))
	if err := credential.Verify(WithResolver(resolver)); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	return map[string]CredentialData{"signed": parseRenderMethodsInput(t, string(raw)), "no proof": plain}
}

func parseOneRenderMethod(t *testing.T, credential CredentialData) RenderMethod {
	t.Helper()
	methods, err := ParseRenderMethods(credential)
	if err != nil || len(methods) == 0 {
		t.Fatalf("ParseRenderMethods() = %+v, %v", methods, err)
	}
	return methods[0]
}

// VC Data Model 2.0 §5.3 lets any object with an id carry a digest of the
// resource, so the template is held to a digest wherever the credential states it.
func TestRenderTemplateIsHeldToEveryDigestStated(t *testing.T) {
	const (
		subject  = `"credentialSubject": {"id": "did:example:subject"}`
		template = `, "renderMethod": {"type": "SuiteRenderMethod", "renderSuite": "static", "template": {"id": "` + templateURL + `"}}`
	)
	bound := map[string]string{
		"digestSRI in relatedResource":       subject + template + `, "relatedResource": {"id": "` + templateURL + `", "digestSRI": "` + goodSRI + `"}`,
		"digestMultibase in relatedResource": subject + template + `, "relatedResource": [{"id": "` + templateURL + `", "digestMultibase": "` + goodMultibase + `"}]`,
		"another spelling of the URL":        subject + template + `, "relatedResource": {"id": "https://T.example/a#x", "digestMultibase": "` + goodMultibase + `"}`,
		"a claim about the template":         `"credentialSubject": {"id": "did:example:subject", "about": {"id": "` + templateURL + `", "digestMultibase": "` + goodMultibase + `"}}` + template,
		"digestSRI on the template":          subject + strings.Replace(template, `"}}`, `", "digestSRI": ["`+goodSRI+`", ""]}}`, 1),
		"the same after an empty one":        subject + strings.Replace(template, `"}}`, `", "digestSRI": ["", "`+goodSRI+`"]}}`, 1),
		"another render method": subject + `, "renderMethod": [{"type": "SuiteRenderMethod", "renderSuite": "static", "template": {"id": "` + templateURL + `"}},
			{"type": "SuiteRenderMethod", "renderSuite": "static", "deliveryMode": "nfc", "template": {"id": "` + templateURL + `", "digestMultibase": "` + goodMultibase + `"}}]`,
		"a digest that is not computed next to one that is": subject + strings.Replace(template, `"}}`, `", "digestMultibase": "`+goodMultibase+`"}}`, 1) +
			`, "relatedResource": {"id": "` + templateURL + `", "digestMultibase": "` + unknownMultibase + `"}`,
		"the same, under another spelling of the URL": subject + strings.Replace(template, `"}}`, `", "digestMultibase": "`+goodMultibase+`"}}`, 1) +
			`, "relatedResource": {"id": "https://T.example/a", "digestMultibase": "` + unknownMultibase + `"}`,
	}
	for name, members := range bound {
		for form, credential := range renderCredentials(t, members) {
			method := parseOneRenderMethod(t, credential)
			if _, err := method.ResolveStatic(t.Context(), credential, RenderOptions{Fetcher: urlFetcher{templateURL: "good"}}); err != nil {
				t.Errorf("%s, %s: ResolveStatic() error = %v", name, form, err)
			}
			_, err := method.ResolveStatic(t.Context(), credential, RenderOptions{Fetcher: urlFetcher{templateURL: "evil"}})
			// The digest the renderer reads on the template has an error of its own.
			if err == nil || (method.Template.Reference.DigestMultibase == "" && !errors.Is(err, ErrRelatedResourceMismatch)) {
				t.Errorf("%s, %s, other bytes: ResolveStatic() error = %v, want ErrRelatedResourceMismatch", name, form, err)
			}
		}
	}

	// A digest nobody can compare is no reason to trust the bytes.
	for name, members := range map[string]string{
		"only a digest that is not computed": `, "relatedResource": {"id": "` + templateURL + `", "digestMultibase": "` + unknownMultibase + `"}`,
		"a digest that is no string":         `, "evidence": {"id": "` + templateURL + `", "type": "Evidence", "digestSRI": 7}`,
		"another digest, then the right one": `, "evidence": [{"id": "` + templateURL + `#x", "type": "Evidence", "digestMultibase": "` + testDigest([]byte("evil")) + `"}],
			"relatedResource": {"id": "` + templateURL + `", "digestMultibase": "` + goodMultibase + `"}`,
		"the right digest, then another": `, "evidence": [{"id": "` + templateURL + `#x", "type": "Evidence", "digestMultibase": "` + goodMultibase + `"}],
			"relatedResource": {"id": "` + templateURL + `", "digestMultibase": "` + testDigest([]byte("evil")) + `"}`,
		"another digest in an object with the same id": `, "evidence": [{"id": "` + templateURL + `", "type": "Evidence", "digestSRI": "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="}],
			"relatedResource": {"id": "` + templateURL + `", "digestSRI": "` + goodSRI + `"}`,
	} {
		for form, credential := range renderCredentials(t, subject+template+members) {
			_, err := parseOneRenderMethod(t, credential).ResolveStatic(t.Context(), credential, RenderOptions{Fetcher: urlFetcher{templateURL: "good"}})
			if !errors.Is(err, ErrRelatedResourceMismatch) {
				t.Errorf("%s, %s: ResolveStatic() error = %v, want ErrRelatedResourceMismatch", name, form, err)
			}
		}
	}

	// A digest counts for a data: URL too.
	for form, credential := range renderCredentials(t, subject+strings.Replace(template, templateURL, "data:text/plain,evil", 1)+
		`, "relatedResource": {"id": "data:text/plain,evil", "digestSRI": "`+goodSRI+`"}`) {
		if _, err := parseOneRenderMethod(t, credential).ResolveStatic(t.Context(), credential, RenderOptions{}); !errors.Is(err, ErrRelatedResourceMismatch) {
			t.Errorf("data: URL, %s: ResolveStatic() error = %v, want ErrRelatedResourceMismatch", form, err)
		}
	}

	// Without a digest for this template any bytes are accepted.
	for form, credential := range renderCredentials(t, subject+template+`, "relatedResource": {"id": "https://t.example/b", "digestSRI": "`+goodSRI+`"},
		"evidence": [{"id": "`+templateURL+`", "type": "Evidence", "digestSRI": null, "digestMultibase": []}, {"id": "`+templateURL+`", "type": "Evidence", "digestSRI": ""}]`) {
		if _, err := parseOneRenderMethod(t, credential).ResolveStatic(t.Context(), credential, RenderOptions{Fetcher: urlFetcher{templateURL: "evil"}}); err != nil {
			t.Errorf("no digest for the template, %s: ResolveStatic() error = %v", form, err)
		}
	}
}

// That a digest counts depends on no data model version, proof or graph.
func TestRenderTemplateIsHeldToADigestInEveryKindOfCredential(t *testing.T) {
	const (
		document = `{"@context": ["https://www.w3.org/%s", {"@vocab": "https://example.org/#", "carried": {"@id": "https://example.org/#carried", "@container": "@graph"}}],
			"type": ["VerifiableCredential"], "issuer": "did:example:issuer", "credentialSubject": {"id": "did:example:subject"},
			"renderMethod": {"type": "SuiteRenderMethod", "renderSuite": "static", "template": {"id": "` + templateURL + `"}},
			"%s": {"id": "` + templateURL + `", "digestSRI": "` + goodSRI + `"}%s}`
		rdf = `, "proof": {"type": "DataIntegrityProof"}`
	)
	for name, members := range map[string][3]string{
		"VC 1.1":                  {"2018/credentials/v1", "about", rdf},
		"VC 1.1, no proof":        {"2018/credentials/v1", "about", ""},
		"JwtProof2020":            {"ns/credentials/v2", "about", `, "proof": {"type": "JwtProof2020", "jwt": "a.b.c"}`},
		"a named graph":           {"ns/credentials/v2", "carried", rdf},
		"a carried one, no proof": {"ns/credentials/v2", "carried", ""},
	} {
		credential := parseRenderMethodsInput(t, fmt.Sprintf(document, members[0], members[1], members[2]))
		method := parseOneRenderMethod(t, credential)
		if _, err := method.ResolveStatic(t.Context(), credential, RenderOptions{Fetcher: urlFetcher{templateURL: "good"}}); err != nil {
			t.Errorf("%s: ResolveStatic() error = %v", name, err)
		}
		if _, err := method.ResolveStatic(t.Context(), credential, RenderOptions{Fetcher: urlFetcher{templateURL: "evil"}}); !errors.Is(err, ErrRelatedResourceMismatch) {
			t.Errorf("%s, other bytes: ResolveStatic() error = %v, want ErrRelatedResourceMismatch", name, err)
		}
	}
}

func TestEveryRendererHoldsTheTemplateToTheRelatedDigest(t *testing.T) {
	for suite, render := range map[string]func(RenderMethod, CredentialData, RenderOptions) error{
		"summary": func(m RenderMethod, c CredentialData, o RenderOptions) error {
			_, err := m.RenderSummary(t.Context(), c, o)
			return err
		},
		"html": func(m RenderMethod, c CredentialData, o RenderOptions) error {
			_, err := m.WrapHTMLTemplate(t.Context(), c, o)
			return err
		},
	} {
		credential := renderCredentials(t, `"credentialSubject": {"id": "did:example:subject"},
			"renderMethod": {"type": "SuiteRenderMethod", "renderSuite": "`+suite+`", "template": {"id": "`+templateURL+`"}},
			"relatedResource": {"id": "`+templateURL+`", "digestSRI": "`+goodSRI+`"}`)["signed"]
		err := render(parseOneRenderMethod(t, credential), credential, RenderOptions{Fetcher: urlFetcher{templateURL: `{"name":"N","description":"D","fields":[]}`}})
		if !errors.Is(err, ErrRelatedResourceMismatch) {
			t.Errorf("%s: error = %v, want ErrRelatedResourceMismatch", suite, err)
		}
	}
}

func TestDereferenceHoldsWhatItFetchesToTheRelatedDigest(t *testing.T) {
	remote := `{"type":"SuiteRenderMethod","renderSuite":"static","template":{"id":"` + templateURL + `"}}`
	const members = `"credentialSubject": {"id": "did:example:subject"},
		"renderMethod": {"id": "` + methodURL + `", "type": "SuiteRenderMethod", "renderSuite": "static"},
		"relatedResource": {"id": "%s", "digestMultibase": "%s"}`

	for form, credential := range renderCredentials(t, fmt.Sprintf(members, methodURL, testDigest([]byte(remote)))) {
		method := parseOneRenderMethod(t, credential)
		if _, err := method.Dereference(t.Context(), urlFetcher{methodURL: remote}); err != nil {
			t.Errorf("%s: Dereference() error = %v", form, err)
		}
		if _, err := method.Dereference(t.Context(), urlFetcher{methodURL: remote + " "}); !errors.Is(err, ErrRelatedResourceMismatch) {
			t.Errorf("%s, other bytes: Dereference() error = %v, want ErrRelatedResourceMismatch", form, err)
		}
	}

	// The digest can be that of the template the fetched method names.
	for form, credential := range renderCredentials(t, fmt.Sprintf(members, templateURL, goodMultibase)) {
		fetched, err := parseOneRenderMethod(t, credential).Dereference(t.Context(), urlFetcher{methodURL: remote})
		if err != nil {
			t.Fatalf("%s: Dereference() error = %v", form, err)
		}
		if _, err := fetched.ResolveStatic(t.Context(), credential, RenderOptions{Fetcher: urlFetcher{templateURL: "evil"}}); !errors.Is(err, ErrRelatedResourceMismatch) {
			t.Errorf("%s, other template bytes: ResolveStatic() error = %v, want ErrRelatedResourceMismatch", form, err)
		}
	}
}

// Without renderProperty the template gets the whole credential
// (WD-20261013 §2.2), and without template the method is fetched from its id. A
// proof over the RDF covers both members for the id of the method, in whatever
// object they stand, so one outside the entry must not go unread. A signature
// over the JSON covers the entry as it stands.
func TestParseRenderMethodsRefusesAMemberStatedOutsideTheEntry(t *testing.T) {
	const (
		members = `"credentialSubject": {"id": "did:example:subject", "name": "n", "about": {"id": "%s"%s}},
			"renderMethod": {"id": "` + methodURL + `", "type": "SuiteRenderMethod", "renderSuite": "static"%s}`
		pointer  = `, "renderProperty": ["/credentialSubject/name"]`
		template = `, "template": "data:text/plain,x"`
	)
	name, issuer := []string{"/credentialSubject/name"}, []string{"/issuer"}
	for title, tc := range map[string]struct {
		aboutID, about, entry string
		refused               bool
		want                  []string // what the entry has
	}{
		"renderProperty in another object":        {methodURL, pointer, template, true, nil},
		"a part of it":                            {methodURL, `, "renderProperty": "/issuer"`, template + pointer, true, name},
		"an empty list in the entry":              {methodURL, pointer, template + `, "renderProperty": []`, true, []string{}},
		"template in another object":              {methodURL, template, pointer, true, name},
		"more than the entry has":                 {methodURL, `, "renderProperty": ["/credentialSubject/name", "/issuer"]`, template + pointer, true, name},
		"another template":                        {methodURL, `, "template": "data:text/plain,y"`, template, true, nil},
		"the same in both":                        {methodURL, template + pointer, template + pointer, false, name},
		"for another id":                          {methodURL + "2", pointer + template, template, false, nil},
		"in the entry":                            {methodURL, "", template + `, "renderProperty": ["/issuer"]`, false, issuer},
		"an empty list in the entry, not another": {methodURL, "", template + `, "renderProperty": []`, false, []string{}},
		"nowhere":                                 {methodURL, "", template, false, nil},
		"a remote template, with less said of it": {methodURL, `, "template": {"id": "` + templateURL + `"}`,
			`, "template": {"id": "` + templateURL + `", "digestSRI": "` + goodSRI + `"}`, false, nil},
	} {
		for form, credential := range renderCredentials(t, fmt.Sprintf(members, tc.aboutID, tc.about, tc.entry)) {
			methods, err := ParseRenderMethods(credential)
			if tc.refused && form == "signed" {
				if !errors.Is(err, ErrNotCompactedForm) {
					t.Errorf("%s, %s: ParseRenderMethods() = %+v, %v, want ErrNotCompactedForm", title, form, methods, err)
				}
				continue
			}
			if err != nil || len(methods) != 1 || !reflect.DeepEqual(methods[0].RenderProperty, tc.want) {
				t.Errorf("%s, %s: ParseRenderMethods() = %+v, %v, want RenderProperty %#v", title, form, methods, err, tc.want)
			}
		}
	}
}

// A JwtProof2020 signs the JSON, so where a member stands is the issuer's word. One
// next to a proof over the RDF changes nothing: anyone can add it.
func TestParseRenderMethodsReadsWhatAJWTSignsByName(t *testing.T) {
	const (
		members = `"credentialSubject": {"id": "did:example:subject", "about": {"id": "` + methodURL + `", "renderProperty": ["/issuer"]}},
			"renderMethod": {"id": "` + methodURL + `", "type": "SuiteRenderMethod", "renderSuite": "static", "template": "data:text/plain,x"}`
		jwt = `{"type": "JwtProof2020", "jwt": "a.b.c"}`
		rdf = `{"type": "DataIntegrityProof", "cryptosuite": "ecdsa-rdfc-2019"}`
	)
	credential := renderCredentials(t, members)["signed"]
	for proof, refused := range map[string]bool{
		jwt:                          false,
		"[" + jwt + ", " + jwt + "]": false,
		"[" + jwt + ", " + rdf + "]": true,
		"[" + rdf + ", " + jwt + "]": true,
		"[" + jwt + ", null]":        true, // not known to sign the JSON
	} {
		var value any
		if err := json.Unmarshal([]byte(proof), &value); err != nil {
			t.Fatal(err)
		}
		credential["proof"] = value
		methods, err := ParseRenderMethods(credential)
		if refused != errors.Is(err, ErrNotCompactedForm) || !refused && (err != nil || len(methods) != 1) {
			t.Errorf("%s: ParseRenderMethods() = %+v, %v, want refused %v", proof, methods, err, refused)
		}
	}
}

// A context can define the terms as a list or as JSON, and what a JSON literal or
// a proof holds is no statement of the credential.
func TestParseRenderMethodsReadsStatementsAsJSONLD(t *testing.T) {
	const (
		document = `{"@context": ["https://www.w3.org/ns/credentials/v2", {"@vocab": "https://example.org/#",
				"renderProperty": {"@id": "https://example.org/#renderProperty"%[1]s}, "sri": {"@id": "https://example.org/#digestSRI"%[1]s},
				"data": {"@id": "https://example.org/#data", "@type": "@json"},
				"carried": {"@id": "https://example.org/#carried", "@container": "@graph"}}],
			"type": ["VerifiableCredential"], "issuer": "did:example:issuer",
			"credentialSubject": {"id": "did:example:subject", %[2]s},
			"renderMethod": {"id": "` + methodURL + `", "type": "SuiteRenderMethod", "renderSuite": "static", "template": {"id": "` + templateURL + `"}%[3]s},
			"proof": {"type": "DataIntegrityProof"%[4]s}}`
		plain     = ""
		list      = `, "@container": "@list"`
		literal   = `, "@type": "@json"`
		about     = `"about": {"id": "` + methodURL + `", "renderProperty": %s}`
		noMention = `"name": "n"`
	)
	pointers := []string{"/issuer", "/type"}
	parse := func(definition, subject, entry, proof string) (CredentialData, []RenderMethod, error) {
		credential := parseRenderMethodsInput(t, fmt.Sprintf(document, definition, subject, entry, proof))
		methods, err := ParseRenderMethods(credential)
		return credential, methods, err
	}

	for name, tc := range map[string][4]string{
		"a list":                       {list, fmt.Sprintf(about, `["/issuer"]`)},
		"an empty list":                {list, fmt.Sprintf(about, `[]`)},
		"a second list in the entry":   {list, noMention, `, "renderProperty": ["/issuer", "/type"], "https://example.org/#renderProperty": {"@list": ["/name"]}`},
		"JSON":                         {literal, fmt.Sprintf(about, `["/issuer"]`)},
		"in the entry, under an IRI":   {plain, noMention, `, "https://example.org/renderProperty": ["/issuer"]`},
		"in the entry, under its IRI":  {plain, noMention, `, "https://example.org/#renderProperty": ["/issuer"]`},
		"an empty list, under its IRI": {plain, noMention, `, "https://example.org/#renderProperty": {"@list": []}`},
	} {
		if _, methods, err := parse(tc[0], tc[1], tc[2], tc[3]); !errors.Is(err, ErrNotCompactedForm) {
			t.Errorf("%s: ParseRenderMethods() = %+v, %v, want ErrNotCompactedForm", name, methods, err)
		}
	}

	for name, tc := range map[string]struct {
		document [4]string
		want     []string
	}{
		"a list in the entry":        {[4]string{list, noMention, `, "renderProperty": ["/issuer", "/type"]`}, pointers},
		"an empty list in the entry": {[4]string{list, noMention, `, "renderProperty": []`}, []string{}},
		"JSON in the entry":          {[4]string{literal, noMention, `, "renderProperty": ["/issuer", "/type"]`}, pointers},
		"empty JSON in the entry":    {[4]string{literal, noMention, `, "renderProperty": []`}, []string{}},
		"in a JSON literal":          {[4]string{plain, `"data": {"id": "` + methodURL + `", "renderProperty": ["/issuer"], "x": {"id": "` + templateURL + `", "digestSRI": "` + goodSRI + `"}}`}, nil},
		"in a proof":                 {[4]string{plain, noMention, "", `, "id": "` + methodURL + `", "https://example.org/#renderProperty": "/issuer"`}, nil},
		"a digest in a proof":        {[4]string{plain, noMention, "", `, "id": "` + templateURL + `", "https://example.org/#digestSRI": "` + goodSRI + `"`}, nil},
		"in another graph":           {[4]string{plain, `"carried": {` + fmt.Sprintf(about, `["/issuer"]`) + `}`}, nil},
		"null":                       {[4]string{plain, fmt.Sprintf(about, "null")}, nil},
	} {
		credential, methods, err := parse(tc.document[0], tc.document[1], tc.document[2], tc.document[3])
		if err != nil || len(methods) != 1 || !reflect.DeepEqual(methods[0].RenderProperty, tc.want) {
			t.Errorf("%s: ParseRenderMethods() = %+v, %v, want RenderProperty %#v", name, methods, err, tc.want)
			continue
		}
		if _, err := methods[0].ResolveStatic(t.Context(), credential, RenderOptions{Fetcher: urlFetcher{templateURL: "evil"}}); err != nil {
			t.Errorf("%s: ResolveStatic() error = %v, want none without a digest", name, err)
		}
	}

	// The digest is read under a term of either kind too.
	for name, definition := range map[string]string{"a list": list, "JSON": literal} {
		credential, methods, err := parse(definition, `"about": {"id": "`+templateURL+`", "sri": ["`+goodSRI+`"]}`, "", "")
		if err != nil || len(methods) != 1 {
			t.Fatalf("digest as %s: ParseRenderMethods() = %+v, %v", name, methods, err)
		}
		if _, err := methods[0].ResolveStatic(t.Context(), credential, RenderOptions{Fetcher: urlFetcher{templateURL: "good"}}); err != nil {
			t.Errorf("digest as %s: ResolveStatic() error = %v", name, err)
		}
		if _, err := methods[0].ResolveStatic(t.Context(), credential, RenderOptions{Fetcher: urlFetcher{templateURL: "evil"}}); !errors.Is(err, ErrRelatedResourceMismatch) {
			t.Errorf("digest as %s, other bytes: ResolveStatic() error = %v, want ErrRelatedResourceMismatch", name, err)
		}
	}
}

// The entries are held to what the credential states for them, with an id or not.
func TestParseRenderMethodsHoldsEachEntryToItsStatements(t *testing.T) {
	const (
		document = `{"@context": ["https://www.w3.org/ns/credentials/v2", {"@vocab": "https://example.org/#",
				"show": {"@id": "https://example.org/#renderProperty"}}],
			"type": ["VerifiableCredential"], "issuer": "did:example:issuer", "credentialSubject": {"id": "did:example:subject"},
			%s, "proof": {"type": "DataIntegrityProof"}}`
		static   = `{"type": "SuiteRenderMethod", "renderSuite": "static"%s}`
		template = `, "template": "data:text/plain,x"`
		pointer  = `, "renderProperty": ["/issuer"]`
		id       = `, "id": "` + methodURL + `"`
	)
	entry := func(members string) string { return fmt.Sprintf(static, members) }

	for name, tc := range map[string]struct {
		renderMethod string
		methods      int // 0 for refused
	}{
		"by name, without an id":         {`"renderMethod": ` + entry(template+pointer), 1},
		"under its IRI, without an id":   {`"renderMethod": ` + entry(template+`, "https://example.org/#renderProperty": ["/issuer"]`), 0},
		"under another term":             {`"renderMethod": ` + entry(template+`, "show": ["/issuer"]`), 0},
		"by a term with another IRI":     {`"renderMethod": ` + entry(`, "@context": {"renderProperty": "https://example.org/#render-property"}`+template+pointer), 1},
		"by name and under another term": {`"renderMethod": ` + entry(template+pointer+`, "show": ["/type"]`), 0},
		"with one of another vocabulary": {`"renderMethod": ` + entry(template+pointer+`, "https://acme.example/#renderProperty": ["/type", "/id"], "https://acme.example/#template": "x"`), 1},
		"with one, and a template by id": {`"renderMethod": ` + entry(`, "template": {"id": "`+templateURL+`"}, "https://acme.example/#template": ["x", "y"]`), 1},
		"with one, and an empty list":    {`"renderMethod": ` + entry(`, "@context": {"renderProperty": {"@id": "https://example.org/#renderProperty", "@container": "@list"}}, "renderProperty": [], "https://acme.example/#renderProperty": "x"`+template), 1},
		"with one, under another term":   {`"renderMethod": ` + entry(template+pointer+`, "show": ["/type"], "https://acme.example/#renderProperty": "x"`), 0},
		"values the context rewrites":    {`"renderMethod": ` + entry(`, "@context": {"@base": "https://b.example/", "renderProperty": {"@id": "https://example.org/#renderProperty", "@type": "@id"}}, "show": ["/type"]`+template+pointer), 0},
		"the same, next to others": {`"renderMethod": ` + entry(`, "@context": {"@base": "https://b.example/", "renderProperty": {"@id": "https://example.org/#renderProperty", "@type": "@id"}}, "show": ["/type"]`+template+pointer+
			`, "https://a.example/#renderProperty": "a", "https://c.example/#renderProperty": "c", "https://d.example/#renderProperty": "d", "https://e.example/#renderProperty": "e"`), 0},
		"only one of another vocabulary": {`"renderMethod": ` + entry(template+`, "https://acme.example/#renderProperty": "x"`), 0},
		"one that has all, and more": {`"renderMethod": ` + entry(template+pointer+`, "https://acme.example/#renderProperty": ["/issuer", "/type"], "https://a.example/#renderProperty": "/issuer",
			"https://c.example/#renderProperty": "/issuer", "https://d.example/#renderProperty": "/issuer", "https://e.example/#renderProperty": "/issuer"`), 0},
		"two methods":                    {`"renderMethod": [` + entry(template+pointer) + `, ` + entry(template) + `]`, 2},
		"two entries of one method":      {`"renderMethod": [` + entry(id+template+pointer) + `, ` + entry(id+template+pointer) + `]`, 2},
		"two ids":                        {`"renderMethod": [` + entry(id+template) + `, ` + entry(`, "id": "https://r.example/2"`+template+pointer) + `]`, 2},
		"the second's pointer moved":     {`"renderMethod": [` + entry(id+template) + `, ` + entry(`, "id": "https://r.example/2"`+template) + `], "about": {"id": "https://r.example/2", "renderProperty": ["/issuer"]}`, 0},
		"the second without a member":    {`"renderMethod": [` + entry(id+template+pointer) + `, ` + entry(id+template) + `]`, 0},
		"the first without a member":     {`"renderMethod": [` + entry(id+template) + `, ` + entry(id+template+pointer) + `]`, 0},
		"a method under its IRI as well": {`"renderMethod": ` + entry(template) + `, "https://www.w3.org/2018/credentials#renderMethod": ` + entry(template+pointer), 0},
		"two alike, one under its IRI":   {`"renderMethod": ` + entry(template) + `, "https://www.w3.org/2018/credentials#renderMethod": ` + entry(template), 0},
		"a member of another vocabulary": {`"renderMethod": ` + entry(template) + `, "https://acme.example/#renderMethod": "x"`, 1},
		"that and a member moved":        {`"renderMethod": ` + entry(id+template) + `, "https://acme.example/#renderMethod": "x", "about": {"id": "` + methodURL + `", "renderProperty": ["/issuer"]}`, 0},
		"a pointer moved that one has":   {`"renderMethod": ` + entry(id+template+pointer+`, "https://acme.example/#renderProperty": "/type"`) + `, "about": {"id": "` + methodURL + `", "renderProperty": "/type"}`, 0},
		"a template under its IRI":       {`"renderMethod": ` + entry(id+`, "https://example.org/#template": "data:text/plain,x"`), 0},
		"another suite, under its IRI":   {`"renderMethod": [{"type": "OtherMethod", "show": ["/issuer"]}, ` + entry(template) + `]`, 1},
	} {
		methods, err := ParseRenderMethods(parseRenderMethodsInput(t, fmt.Sprintf(document, tc.renderMethod)))
		if tc.methods == 0 {
			if !errors.Is(err, ErrNotCompactedForm) {
				t.Errorf("%s: ParseRenderMethods() = %+v, %v, want ErrNotCompactedForm", name, methods, err)
			}
			continue
		}
		if err != nil || len(methods) != tc.methods {
			t.Errorf("%s: ParseRenderMethods() = %+v, %v, want %d methods", name, methods, err, tc.methods)
		}
	}

	// An entry with neither template nor id has nothing to render.
	bare := `"renderMethod": ` + entry(`, "https://example.org/#template": "data:text/plain,x"`+pointer)
	if methods, err := ParseRenderMethods(parseRenderMethodsInput(t, fmt.Sprintf(document, bare))); err != nil || len(methods) != 0 {
		t.Errorf("nothing to render: ParseRenderMethods() = %+v, %v, want no method", methods, err)
	}

	// VC 1.1 does not define renderMethod, so there a method under any other name counts.
	for _, name := range []string{"https://z.example/#renderMethod", "https://www.w3.org/2018/credentials#renderMethod"} {
		other := `"renderMethod": ` + entry(id+template) + `, "` + name + `": "x", "about": {"id": "` + methodURL + `", "renderProperty": ["/issuer"]}`
		methods, err := ParseRenderMethods(parseRenderMethodsInput(t, strings.Replace(fmt.Sprintf(document, other), "ns/credentials/v2", "2018/credentials/v1", 1)))
		if !errors.Is(err, ErrNotCompactedForm) {
			t.Errorf("VC 1.1, a method under %s: ParseRenderMethods() = %+v, %v, want ErrNotCompactedForm", name, methods, err)
		}
	}

	// For the same reason a context can give it any IRI.
	v1 := strings.NewReplacer("ns/credentials/v2", "2018/credentials/v1",
		`"show":`, `"renderMethod": "https://example.org/#render-method", "show":`).Replace(document)
	methods, err := ParseRenderMethods(parseRenderMethodsInput(t, fmt.Sprintf(v1, `"renderMethod": `+entry(template+pointer))))
	if err != nil || len(methods) != 1 {
		t.Errorf("renderMethod with another IRI: ParseRenderMethods() = %+v, %v, want one method", methods, err)
	}
}

// Objects of many render methods can stand in one another. Comparing them must not
// cost the size of the innermost once for each.
func TestParseRenderMethodsComparesNestedObjectsOnce(t *testing.T) {
	const depth, size = 300, 128 << 10
	entries := make([]any, depth)
	var nested any = map[string]any{"name": strings.Repeat("n", size)}
	for i := range entries {
		id := fmt.Sprintf("https://r.example/%d", i)
		entries[i] = map[string]any{"id": id, "type": "SuiteRenderMethod", "renderSuite": "static", "template": map[string]any{"id": templateURL}}
		nested = map[string]any{"id": id, "template": map[string]any{"about": nested}}
	}
	credential := CredentialData{
		"@context":          []any{"https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"},
		"type":              []any{"VerifiableCredential"},
		"issuer":            "did:example:issuer",
		"credentialSubject": map[string]any{"about": nested},
		"renderMethod":      entries,
		"proof":             map[string]any{"type": "DataIntegrityProof"},
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := ParseRenderMethods(credential)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrNotCompactedForm) {
		t.Errorf("ParseRenderMethods() error = %v, want ErrNotCompactedForm", err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > depth*size/2 {
		t.Errorf("ParseRenderMethods() allocated %d bytes for %d objects around %d bytes", allocated, depth, size)
	}
}

// One object can state digests under any number of names, and in lists at any depth.
// Reading them must not parse its URL once for each, nor copy them at every level.
func TestParseRenderMethodsReadsTheDigestsOfAnObjectOnce(t *testing.T) {
	const url = "https://t.example/"
	manyNames := map[string]any{"id": url + strings.Repeat("é", 1<<10)}
	for i := range 2000 {
		manyNames[fmt.Sprintf("https://%d.example/#digestSRI", i)] = goodSRI
	}
	var nested any = slices.Repeat([]any{goodSRI}, 2000)
	for range 1000 {
		nested = []any{nested}
	}
	for name, about := range map[string]any{"many names": manyNames, "nested lists": map[string]any{"id": url, "digestSRI": nested}} {
		credential := CredentialData{
			"credentialSubject": map[string]any{"about": about},
			"renderMethod":      map[string]any{"type": "SuiteRenderMethod", "renderSuite": "static", "template": "data:text/plain,x"},
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		parseOneRenderMethod(t, credential)
		runtime.ReadMemStats(&after)
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 10<<20 {
			t.Errorf("%s: ParseRenderMethods() allocated %d bytes for 2000 digests of one URL", name, allocated)
		}
	}
}

// A credential built in Go, not decoded, holds other types for the same JSON.
func TestParseRenderMethodsReadsDigestsOfDataBuiltInGo(t *testing.T) {
	credential := CredentialData{
		"renderMethod":    map[string]any{"type": "SuiteRenderMethod", "renderSuite": "static", "template": map[string]any{"id": templateURL}},
		"relatedResource": []map[string]any{{"id": templateURL, "digestSRI": []string{goodSRI}}},
	}
	method := parseOneRenderMethod(t, credential)
	if _, err := method.ResolveStatic(t.Context(), credential, RenderOptions{Fetcher: urlFetcher{templateURL: "good"}}); err != nil {
		t.Errorf("ResolveStatic() error = %v", err)
	}
	if _, err := method.ResolveStatic(t.Context(), credential, RenderOptions{Fetcher: urlFetcher{templateURL: "evil"}}); !errors.Is(err, ErrRelatedResourceMismatch) {
		t.Errorf("other bytes: ResolveStatic() error = %v, want ErrRelatedResourceMismatch", err)
	}

	// Data that is no JSON cannot be read for digests.
	credential["credentialSubject"] = map[string]any{"score": math.NaN()}
	if _, err := ParseRenderMethods(credential); err == nil || !strings.Contains(err.Error(), "digests") {
		t.Errorf("NaN: ParseRenderMethods() error = %v, want one that names the digests", err)
	}
	delete(credential, "credentialSubject")

	// Without a digest the method equals the one written in Go.
	delete(credential, "relatedResource")
	want := RenderMethod{Type: "SuiteRenderMethod", RenderSuite: "static", Template: &Template{Reference: &TemplateReference{ID: templateURL}}}
	if got := parseOneRenderMethod(t, credential); !reflect.DeepEqual(got, want) {
		t.Errorf("without a digest: ParseRenderMethods() = %#v, want %#v", got, want)
	}
}
