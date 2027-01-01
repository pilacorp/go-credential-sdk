package diproof

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
)

// The bundled contexts say which IRI a member has. One that gives a member the
// checks read an IRI this package does not know would leave that member to the
// JSON alone.
func TestDocumentMembers_AreTheTermsOfTheBundledContexts(t *testing.T) {
	names := map[string]bool{}
	for _, name := range documentMembers {
		names[name] = true
	}
	files, err := filepath.Glob("../ldproc/w3c.*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no bundled context: %v", err)
	}
	// security/v2 takes the prefix sec from security/v1, which it imports.
	defined := map[string]bool{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var context struct {
			Terms any `json:"@context"`
		}
		if err := json.Unmarshal(raw, &context); err != nil {
			t.Fatal(err)
		}
		eachTerm(context.Terms, map[string]string{"sec": securityVocab}, func(name, iri string) {
			if names[name] {
				defined[name] = true
				if documentMembers[iri] != name {
					t.Errorf("%s gives %s the IRI %s, which the checks do not read", filepath.Base(file), name, iri)
				}
			}
		})
	}
	for name := range names {
		if !defined[name] {
			t.Errorf("no bundled context defines %s", name)
		}
	}
}

// eachTerm calls visit with every term of a context and of those scoped to it.
func eachTerm(context any, prefixes map[string]string, visit func(name, iri string)) {
	switch c := context.(type) {
	case []any:
		for _, one := range c {
			eachTerm(one, prefixes, visit)
		}
	case map[string]any:
		known := maps.Clone(prefixes)
		if known == nil {
			known = map[string]string{}
		}
		for name, v := range c {
			if iri, ok := v.(string); ok {
				known[name] = iri
			}
		}
		for name, v := range c {
			definition, _ := v.(map[string]any)
			iri, ok := v.(string)
			if !ok {
				iri, _ = definition["@id"].(string)
			}
			if prefix, rest, ok := strings.Cut(iri, ":"); ok && !strings.HasPrefix(rest, "//") && known[prefix] != "" {
				iri = known[prefix] + rest
			}
			visit(name, iri)
			eachTerm(definition["@context"], known, visit)
		}
	}
}

// Under each @context a document of the SDK can have, what is read from the
// statements is what the JSON says, value and type.
func TestSignedDocument_ReadsWhatTheJSONSays(t *testing.T) {
	const (
		v1, v2    = "https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2"
		status    = "https://www.w3.org/ns/credentials/status/v1"
		examples  = "https://www.w3.org/ns/credentials/examples/v2"
		undefined = "https://www.w3.org/ns/credentials/undefined-terms/v2"
	)
	dates := map[string]any{"validFrom": "2020-01-01T00:00:00Z", "validUntil": "2030-01-01T00:00:00Z",
		"issuanceDate": "2020-01-02T00:00:00Z", "expirationDate": "2030-01-02T00:00:00Z"}
	digests := map[string]any{"digestSRI": "sha256-AA", "digestMultibase": "uAA"}
	entry := map[string]any{"statusPurpose": "revocation", "statusListCredential": "https://status.example/1",
		"statusListIndex": "5", "statusSize": json.Number("8")}
	list := map[string]any{"statusPurpose": "suspension", "encodedList": "uAA"}

	for name, c := range map[string]struct {
		contexts []any
		reads    []string // the parts the contexts define
	}{
		"1.1":                     {[]any{v1}, []string{"validFrom", "validUntil", "issuanceDate", "expirationDate"}},
		"1.1 and status":          {[]any{v1, status}, []string{"validFrom", "validUntil", "issuanceDate", "expirationDate", "entry", "list"}},
		"1.1 and examples":        {[]any{v1, examples}, []string{"validFrom", "validUntil", "issuanceDate", "expirationDate", "entry", "list"}},
		"1.1 and undefined-terms": {[]any{v1, undefined}, []string{"validFrom", "validUntil", "issuanceDate", "expirationDate", "entry", "list"}},
		"2.0":                     {[]any{v2}, []string{"validFrom", "validUntil", "entry", "list", "digests"}},
		"2.0 and examples":        {[]any{v2, examples}, []string{"validFrom", "validUntil", "issuanceDate", "expirationDate", "entry", "list", "digests"}},
		"2.0 and undefined-terms": {[]any{v2, undefined}, []string{"validFrom", "validUntil", "issuanceDate", "expirationDate", "entry", "list", "digests"}},
	} {
		t.Run(name, func(t *testing.T) {
			has := func(part string) bool { return slices.Contains(c.reads, part) }
			schema := "JsonSchema"
			if c.contexts[0] == v1 {
				schema = "JsonSchemaValidator2018"
			}
			doc := map[string]any{"@context": c.contexts, "id": "urn:uuid:c", "type": []any{"VerifiableCredential"}, "issuer": "did:example:a",
				"credentialSchema":  map[string]any{"id": "https://schema.example/1", "type": schema},
				"credentialSubject": map[string]any{"id": "urn:uuid:l"}}
			want := map[string]any{}
			for date, value := range dates {
				if has(date) {
					doc[date], want[date] = value, value
				}
			}
			if has("entry") {
				doc["credentialStatus"] = plus(entry, "id", "urn:uuid:s", "type", "BitstringStatusListEntry")
			}
			if has("list") {
				doc["credentialSubject"] = plus(list, "id", "urn:uuid:l", "type", "BitstringStatusList")
			}
			if has("digests") {
				doc["relatedResource"] = plus(digests, "id", "https://schema.example/1")
			}
			form, err := ldproc.CanonicalizeNQuads(doc)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := SignedDocument(form, "VerifiableCredential", nil, false)
			if err != nil {
				t.Fatal(err)
			}
			equal(t, "dates", signed.Validity(), want)
			equal(t, "issuer", signed.Values("issuer"), []any{"did:example:a"})
			equal(t, "schemas", len(signed.Nodes("credentialSchema")), 1)
			if has("entry") {
				equal(t, "entry", signed.Nodes("credentialStatus")[0].Members(slices.Collect(maps.Keys(entry))...), entry)
			}
			if has("list") {
				equal(t, "list", signed.Nodes("credentialSubject")[0].Members("statusPurpose", "encodedList"), list)
			}
			if has("digests") {
				equal(t, "relatedResource", signed.RelatedResource(), map[string]any{"relatedResource": []any{plus(digests, "id", "https://schema.example/1")}})
			}

			form, err = ldproc.CanonicalizeNQuads(map[string]any{"@context": c.contexts, "id": "urn:uuid:p", "type": []any{"VerifiablePresentation"},
				"holder": "did:example:h", "verifiableCredential": []any{doc}})
			if err != nil {
				t.Fatal(err)
			}
			if signed, err = SignedDocument(form, "VerifiablePresentation", nil, false); err != nil {
				t.Fatal(err)
			}
			equal(t, "carried", len(signed.Nodes("verifiableCredential")), 1)
		})
	}
}

func plus(members map[string]any, more ...any) map[string]any {
	out := maps.Clone(members)
	for i := 0; i < len(more); i += 2 {
		out[more[i].(string)] = more[i+1]
	}
	return out
}

func equal(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s: read %#v, want %#v", what, got, want)
	}
}
