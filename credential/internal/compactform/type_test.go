package compactform

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// typeRules reads the subject by name, so CheckSigned walks it as Check does.
var typeRules = Rules{Single: []string{"issuer"}, Nodes: []string{"credentialSubject"}, Read: []string{"credentialSubject"}, NamedVCDMTerms: true}

func checks(t *testing.T, doc object) map[string]error {
	t.Helper()
	return map[string]error{
		"Check":       Check(doc, typeRules, processor.JSONLDOptions{}),
		"CheckSigned": CheckSigned(doc, typeRules, processor.JSONLDOptions{}),
	}
}

func fromJSON(t *testing.T, text string) interface{} {
	t.Helper()
	var v interface{}
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// notStrings are the JSON values that name no type, alone and in a list.
var notStrings = []string{`{"a":"b"}`, `{}`, `[["a"]]`, `[{"a":"b"}]`, `["urn:example:T",{"a":"b"}]`, `[{"a":"b"},"urn:example:T"]`,
	`1`, `1.5`, `true`, `[1]`, `null`, `[]`, `[null]`}

// Under a term whose context gives "type" another meaning, the member is a
// property like any other and may hold any value. The type the document signs
// under the other name still has to stand in "type" when it is a bundled term:
// that is where a reader looks for it.
func TestCheck_ATypeThatIsAnotherProperty(t *testing.T) {
	terms := object{"part": object{"@id": "https://www.w3.org/ns/credentials/undefined-term#part",
		"@context": object{"type": "https://example.org/type", "kind": "@type"}}}
	doc := func(kind, raw interface{}) object {
		return signedDoc(nil, object{
			"@context":          []interface{}{vcdmV2, terms, "https://www.w3.org/ns/credentials/undefined-terms/v2"},
			"credentialSubject": object{"id": "did:example:subject", "part": object{"kind": kind, "type": raw}},
		})
	}
	iri, term := "urn:example:T", "JsonSchemaCredential"
	for _, tc := range []struct{ kind, raw string }{
		{`"` + iri + `"`, `"` + iri + `"`}, {`"` + iri + `"`, `"text"`},
		{`"` + iri + `"`, `1`}, {`"` + iri + `"`, `1.5`}, {`"` + iri + `"`, `true`}, {`"` + iri + `"`, `[1]`},
		{`"` + iri + `"`, `{"a":"b"}`}, {`"` + iri + `"`, `{}`}, {`"` + iri + `"`, `[["a"]]`}, {`"` + iri + `"`, `[{"a":"b"}]`},
		{`["` + iri + `","urn:example:U"]`, `["` + iri + `",{"a":"b"}]`}, {`["` + iri + `","urn:example:U"]`, `[1,2]`},
	} {
		for name, err := range checks(t, doc(fromJSON(t, tc.kind), fromJSON(t, tc.raw))) {
			if err != nil {
				t.Errorf("kind %s, type %s: %s = %v", tc.kind, tc.raw, name, err)
			}
		}
	}
	for name, err := range checks(t, doc([]interface{}{iri, "urn:example:U"}, 1.0)) {
		if !errors.Is(err, processor.ErrNotCompactedForm) {
			t.Errorf("two types signed, one value in type: %s = %v, want ErrNotCompactedForm", name, err)
		}
	}
	for _, text := range notStrings {
		for name, err := range checks(t, doc(term, fromJSON(t, text))) {
			if !errors.Is(err, processor.ErrNotCompactedForm) || !strings.Contains(err.Error(), `"credentialSubject.part.type`) {
				t.Errorf("a bundled type, %s: %s = %v, want ErrNotCompactedForm at credentialSubject.part.type", text, name, err)
			}
		}
	}
}

// A "type" inside a JSON literal is no type of a node: the schema of a
// JsonSchemaCredential may describe a property of that name, with any value
// JSON Schema allows there.
func TestCheck_ATypeInsideAJSONLiteral(t *testing.T) {
	doc := func(literal interface{}) object {
		d := signedDoc(object{}, object{"credentialSubject": object{"id": "https://example.org/schema.json", "type": "JsonSchema", "jsonSchema": literal}})
		d["type"] = []interface{}{"VerifiableCredential", "JsonSchemaCredential"}
		return d
	}
	for _, text := range append(notStrings, `"string"`, `["string","null"]`) {
		literal := object{"type": "object", "properties": object{"type": fromJSON(t, text)}}
		for name, err := range checks(t, doc(literal)) {
			if err != nil {
				t.Errorf("%s: %s = %v", text, name, err)
			}
		}
	}
}
