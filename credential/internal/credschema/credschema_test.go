package credschema

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	rootURL   = "https://schemas.invalid/root.json"
	draft2020 = `"$schema":"https://json-schema.org/draft/2020-12/schema",`
)

// serve answers from docs and records what it is asked for.
func serve(docs map[string]string, asked *[]string) Load {
	return func(url string) ([]byte, error) {
		if asked != nil {
			*asked = append(*asked, url)
		}
		if doc, ok := docs[url]; ok {
			return []byte(doc), nil
		}
		return nil, errors.New("no such document")
	}
}

func validate(t *testing.T, schema, doc string) error {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(doc), &m); err != nil {
		t.Fatal(err)
	}
	v, err := New(m, serve(map[string]string{rootURL: schema}, nil), false)
	if err != nil {
		t.Fatal(err)
	}
	return v.Validate(rootURL)
}

func TestValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		schema, doc string
		want        string // in the error; "" is valid
	}{
		"valid":                         {`{"required":["a"],"properties":{"a":{"type":"string"}}}`, `{"a":"x"}`, ""},
		"no $schema is draft-07":        {`{"items":[{}],"dependencies":{"a":["b"]}}`, `{"a":1}`, `"": dependencies "b"`},
		"2020-12 unevaluatedProperties": {`{` + draft2020 + `"properties":{"a":{}},"unevaluatedProperties":false}`, `{"a":1,"b":1}`, `"/b": not allowed`},
		"2020-12 dependentRequired":     {`{` + draft2020 + `"dependentRequired":{"a":["b"]}}`, `{"a":1}`, `"": dependentRequired "b"`},
		"2020-12 prefixItems":           {`{` + draft2020 + `"properties":{"a":{"prefixItems":[{"type":"string"}]}}}`, `{"a":[1]}`, `"/a/0": type`},
		"format":                        {`{"properties":{"a":{"format":"date-time"}}}`, `{"a":"2025-01-01"}`, `"/a": format`},
		"required":                      {`{"required":["a","b"]}`, `{}`, `"": required "a", "b"`},
		"additionalProperties":          {`{"additionalProperties":false}`, `{"a":1}`, `"": additionalProperties "a"`},
		"propertyNames":                 {`{"propertyNames":{"maxLength":1}}`, `{"ab":1}`, `failed: propertyNames "ab"`},
		"not":                           {`{"properties":{"a":{"not":{"type":"string"}}}}`, `{"a":"x"}`, `"/a": not`},
		"pointer of an odd name":        {`{"properties":{"a/b~c":{"type":"string"}}}`, `{"a/b~c":1}`, `"/a~1b~0c": type`},
		"itself":                        {`{"$ref":"#"}`, `{}`, "refers to itself"},
		"itself in allOf":               {`{"allOf":[{"$ref":"#"}]}`, `{}`, "refers to itself"},
		"itself in not":                 {`{"not":{"$ref":"#"}}`, `{}`, ""},
		"not a schema":                  {`{"type":"strin"}`, `{}`, "cannot be used"},
		"boolean exclusiveMaximum":      {`{"maximum":1,"exclusiveMaximum":true}`, `{}`, "cannot be used"},
		"nested 2019-09 schema":         {`{"$schema":"https://json-schema.org/draft/2019-09/schema","properties":{"a":{"required":"name"}}}`, `{}`, "cannot be used"},
		"not JSON":                      {`{`, `{}`, "failed to load schema"},
		"number no one can expand":      {`{"maximum":1e99999999}`, `{}`, "failed to load schema"},
		"$schema nobody serves":         {`{"$schema":"https://schemas.invalid/meta"}`, `{}`, `failed to load schema "https://schemas.invalid/meta"`},
	} {
		t.Run(name, func(t *testing.T) {
			err := validate(t, tc.schema, tc.doc)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// JSON Schema Validation leaves the check of format to the implementation in
// drafts 4, 6 and 7, and has it off unless asked for in 2019-09 (§7.2.2) and
// 2020-12 (§7.2.1); a meta-schema turns it on by its vocabulary. A schema behind
// a $ref follows its own $schema.
func TestValidate_Format(t *testing.T) {
	const metaURL, refToIt = "https://schemas.invalid/meta", "https://schemas.invalid/ref.json"
	meta := func(draft, vocab string) string {
		return `{"$schema":"https://json-schema.org/draft/` + draft + `/schema","$vocabulary":{
			"https://json-schema.org/draft/` + draft + `/vocab/core":true,
			"https://json-schema.org/draft/` + draft + `/vocab/applicator":true,
			"https://json-schema.org/draft/` + draft + `/vocab/` + vocab + `":true}}`
	}
	for name, tc := range map[string]struct {
		schema, meta string
		byDefault    bool // whether format is checked without checkFormat
	}{
		"no $schema":         {"", "", true},
		"draft-04":           {"http://json-schema.org/draft-04/schema#", "", true},
		"draft-06":           {"http://json-schema.org/draft-06/schema#", "", true},
		"draft-07":           {"http://json-schema.org/draft-07/schema#", "", true},
		"2019-09":            {"https://json-schema.org/draft/2019-09/schema", "", false},
		"2020-12":            {"https://json-schema.org/draft/2020-12/schema", "", false},
		"2019-09 asserting":  {metaURL, meta("2019-09", "format"), true},
		"2020-12 annotating": {metaURL, meta("2020-12", "format-annotation"), false},
		"2020-12 asserting":  {metaURL, meta("2020-12", "format-assertion"), true},
	} {
		t.Run(name, func(t *testing.T) {
			schema := map[string]interface{}{"properties": map[string]interface{}{"a": map[string]string{"format": "date-time"}}}
			if tc.schema != "" {
				schema["$schema"] = tc.schema
			}
			raw, err := json.Marshal(schema)
			if err != nil {
				t.Fatal(err)
			}
			otherDraft := `"$schema":"http://json-schema.org/draft-07/schema#",`
			if tc.byDefault {
				otherDraft = draft2020
			}
			load := serve(map[string]string{rootURL: string(raw), metaURL: tc.meta, refToIt: `{` + otherDraft + `"$ref":"` + rootURL + `"}`}, nil)
			for _, checkFormat := range []bool{false, true} {
				for value, valid := range map[string]bool{"2025-01-01T00:00:00Z": true, "2025-01-01": false} {
					for _, id := range []string{rootURL, refToIt} {
						// A Validator of its own: one that has read a schema does not read it
						// again behind the $ref.
						v, err := New(map[string]interface{}{"a": value}, load, checkFormat)
						if err != nil {
							t.Fatal(err)
						}
						err = v.Validate(id)
						if refused := !valid && (tc.byDefault || checkFormat); refused != errors.Is(err, ErrMismatch) || !refused && err != nil {
							t.Errorf("checkFormat %v, %s, %s: err = %v, want a mismatch: %v", checkFormat, id, value, err, refused)
						}
					}
				}
			}
		})
	}
}

// Validation 2020-12 §7.2.2 and 2019-09 §7.2.2: under either vocabulary every format
// that §7.3 defines is checked. A valid value beside each shows that format decides.
func TestValidate_EveryDefinedFormatIsChecked(t *testing.T) {
	const metaURL, vocab = "https://schemas.invalid/meta", `"https://json-schema.org/draft/`
	for _, tc := range []struct{ format, valid, malformed string }{
		{"date-time", "2025-01-01T00:00:00Z", "2025-01-01"}, // §7.3.1
		{"date", "2025-01-01", "2025-02-30"},
		{"time", "10:00:00Z", "10:00:00"},
		{"duration", "P1D", "1D"},
		{"email", "joe@example.com", "joe"}, // §7.3.2
		{"idn-email", "실례@실례.테스트", "실례"},
		{"hostname", "example.com", "-a.example"}, // §7.3.3
		{"idn-hostname", "실례.테스트", "실례..테스트"},
		{"ipv4", "192.0.2.1", "192.0.2.256"}, // §7.3.4
		{"ipv6", "2001:db8::1", "2001:db8::1::1"},
		{"uri", "https://example.com/a", "/a"}, // §7.3.5
		{"uri-reference", "/a", "http://[a"},
		{"iri", "https://example.com/ü", "/ü"},
		{"iri-reference", "/ü", "http://[ü"},
		{"uuid", "2eb8aa08-aa98-11ea-b4aa-73b441d16380", "2eb8aa08"},
		{"uri-template", "/a/{b}", "/a/{b"},    // §7.3.6
		{"json-pointer", "/a", "a"},            // §7.3.7
		{"relative-json-pointer", "1/a", "/a"}, //
		{"regex", "^a+$", "^(a"},               // §7.3.8
	} {
		for draft, vocabulary := range map[string]string{"2019-09": "format", "2020-12": "format-assertion"} {
			for value, valid := range map[string]bool{tc.valid: true, tc.malformed: false} {
				v, err := New(map[string]interface{}{"a": value}, serve(map[string]string{
					rootURL: `{"$schema":"` + metaURL + `","properties":{"a":{"format":"` + tc.format + `"}}}`,
					metaURL: `{"$schema":` + vocab + draft + `/schema","$vocabulary":{` + vocab + draft + `/vocab/core":true,` +
						vocab + draft + `/vocab/applicator":true,` + vocab + draft + `/vocab/` + vocabulary + `":true}}`}, nil), false)
				if err != nil {
					t.Fatal(err)
				}
				if err := v.Validate(rootURL); valid && err != nil || !valid && !errors.Is(err, ErrMismatch) {
					t.Errorf("%s, %s, %q: err = %v, want valid: %v", draft, tc.format, value, err, valid)
				}
			}
		}
	}
}

// A schema that tells values apart by format: as an annotation, format lets
// every value into both branches, so oneOf refuses each.
func TestValidate_FormatInOneOf(t *testing.T) {
	const branches = `"properties":{"a":{"oneOf":[{"format":"ipv4"},{"format":"ipv6"}]}}}`
	for _, tc := range []struct {
		schema          string
		checkFormat, ok bool
	}{
		{`{` + draft2020 + branches, false, false},
		{`{` + draft2020 + branches, true, true},
		{`{` + branches, false, true}, // draft-07
	} {
		v, err := New(map[string]interface{}{"a": "192.0.2.1"}, serve(map[string]string{rootURL: tc.schema}, nil), tc.checkFormat)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.Validate(rootURL); tc.ok && err != nil || !tc.ok && (!errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), "oneOf")) {
			t.Errorf("%s, checkFormat %v: err = %v, want valid: %v", tc.schema, tc.checkFormat, err, tc.ok)
		}
	}
}

// A meta-schema with format-assertion. 2020-12 Core §8.1.2: its value "has no
// impact if the implementation understands the vocabulary". Validation §7.2.2:
// format is asserted, with "full validation support" for each format of §7.3;
// §7.2.3: "implementations MUST fail upon encountering unknown formats". 2019-09
// has no such vocabulary; its vocabulary format with true asks for a check of all
// defined formats too (§7.2.2), and an unknown format is no failure (§7.2.3).
func TestValidate_FormatAssertion(t *testing.T) {
	const (
		metaURL, otherURL, childURL = "https://schemas.invalid/meta", "https://schemas.invalid/other", "https://schemas.invalid/child.json"
		dialects                    = "https://json-schema.org/draft/"
		// In the error: a value that fails, a format that is refused, another defect.
		fails, unknown, unusable = `"/a": format`, `cannot be used: format not supported at "#`, "cannot be used"
	)
	meta := func(schema, vocabs string) string {
		return `{"$schema":"` + schema + `","$vocabulary":{"` + dialects + `2020-12/vocab/core":true,"` + dialects + `2020-12/vocab/applicator":true,` + vocabs + `}}`
	}
	asserting := meta(dialects+"2020-12/schema", `"`+dialects+`2020-12/vocab/format-assertion":true`)
	optional := meta(dialects+"2020-12/schema", `"`+dialects+`2020-12/vocab/format-assertion":false`)
	annotating := meta(dialects+"2020-12/schema", `"`+dialects+`2020-12/vocab/format-annotation":true`)
	validating := meta(dialects+"2020-12/schema", `"`+dialects+`2020-12/vocab/validation":true,"`+dialects+`2020-12/vocab/meta-data":true,"`+dialects+`2020-12/vocab/format-assertion":true`)
	const meta2019 = `{"$schema":"` + dialects + `2019-09/schema","$vocabulary":{"` + dialects + `2019-09/vocab/core":true,"` +
		dialects + `2019-09/vocab/applicator":true,"` + dialects + `2019-09/vocab/format":true}}`
	const under, a = `{"$schema":"` + metaURL + `",`, `"properties":{"a":{"format":"`
	const embedded = `"$id":"https://schemas.invalid/x","$schema":"` + metaURL + `",`
	const exclusive = `"$schema":"http://json-schema.org/draft-04/schema#","maximum":5,"exclusiveMaximum":true`
	for name, tc := range map[string]struct {
		meta, schema, want string
	}{
		"true, a value that fails":        {asserting, under + a + `date"}}}`, fails},
		"false, a value that fails":       {optional, under + a + `date"}}}`, fails},
		"true, an unknown format":         {asserting, under + a + `shoe-size"}}}`, unknown + `/properties/a": "shoe-size", in "https://schemas.invalid/root.json"`},
		"false, an unknown format":        {optional, under + a + `shoe-size"}}}`, unknown + `/properties/a": "shoe-size", in "https://schemas.invalid/root.json"`},
		"true, idn-email":                 {asserting, under + a + `idn-email"}}}`, fails},
		"false, idn-email":                {optional, under + a + `idn-email"}}}`, fails},
		"true, idn-hostname, and it fits": {asserting, under + a + `idn-hostname"}}}`, ""},
		"idn-email, behind a $ref":        {asserting, `{` + draft2020 + `"$ref":"https://schemas.invalid/idn.json"}`, fails},
		"idn-email, embedded in draft-07": {asserting, `{"definitions":{"x":{` + embedded + a + `idn-email"}}}},"allOf":[{"$ref":"#/definitions/x"}]}`, fails},
		"idn-email, 2019-09 with true":    {meta2019, under + a + `idn-email"}}}`, fails},
		"unknown, 2019-09 with true":      {meta2019, under + a + `shoe-size"}}}`, ""},
		"idn-email, draft-07 beside it":   {asserting, `{"definitions":{"x":{` + embedded + a + `ipv4"}}}},` + a + `idn-email"}}}`, ""},
		"idn-email, 2020-12":              {"", `{` + draft2020 + a + `idn-email"}}}`, ""},
		"idn-email, draft-07":             {"", `{` + a + `idn-email"}}}`, ""},
		"regex":                           {asserting, under + a + `regex"}}}`, ""},
		"unknown, behind anyOf":           {asserting, under + `"anyOf":[true,{"format":"shoe-size"}]}`, unknown},
		"unknown, behind not":             {asserting, under + `"not":{"format":"shoe-size"}}`, unknown},
		"in a const":                      {validating, under + `"properties":{"b":{"const":{"format":"shoe-size"}}}}`, ""},
		"in an enum":                      {validating, under + `"properties":{"b":{"enum":[{"format":"shoe-size"}]}}}`, ""},
		"in a default":                    {validating, under + `"properties":{"b":{"default":{"format":"shoe-size"}}}}`, ""},
		"in examples":                     {validating, under + `"properties":{"b":{"examples":[{"format":"shoe-size"}]}}}`, ""},
		"in an enum, and applied":         {validating, under + `"properties":{"a":{"format":"shoe-size","enum":[{"format":"shoe-size"},"12"]}}}`, unknown},
		"unknown, only behind a $ref":     {validating, under + `"$defs":{"x":{"format":"shoe-size"}},"allOf":[{"$ref":"#/$defs/x"}]}`, unknown + `/$defs/x"`},
		"unknown, in what nothing uses":   {asserting, under + `"$defs":{"x":{"format":"shoe-size"}}}`, ""},
		"unknown, at a $dynamicAnchor":    {asserting, under + `"$defs":{"x":{"$dynamicAnchor":"x","format":"shoe-size"}}}`, unknown},
		"beside a $ref":                   {asserting, under + `"$defs":{"x":{}},"properties":{"a":{"$ref":"#/$defs/x","format":"idn-email"}}}`, fails},
		"beside a $ref, 2019-09":          {meta2019, under + `"$defs":{"x":{}},"properties":{"a":{"$ref":"#/$defs/x","format":"idn-email"}}}`, fails},
		"beside a $ref, draft-07":         {asserting, `{"definitions":{"x":{` + embedded + a + `ipv4"}}},"y":{}},"properties":{"a":{"$ref":"#/definitions/y","format":"date"}}}`, ""},
		"a property called format":        {asserting, under + `"properties":{"format":{"format":"date"}}}`, ""},
		"unknown, in one called format":   {asserting, under + `"properties":{"format":{"format":"shoe-size"}}}`, unknown + `/properties/format"`},
		"unknown, in one called ~1":       {asserting, under + `"properties":{"~1":{"format":"shoe-size"}}}`, unknown + `/properties/~01"`},
		"unknown, before a known one":     {asserting, under + `"anyOf":[{"format":"shoe-size"},{"format":"date"},true]}`, unknown + `/anyOf/0"`},
		"a long name":                     {asserting, under + a + strings.Repeat("n", 300) + `"}}}`, unknown + `/properties/a": "nnn`},
		"under the draft's own schema":    {"", `{"$schema":"` + dialects + `2020-12/meta/format-assertion","format":"shoe-size"}`, unknown},
		"the same, with a fragment":       {"", `{"$schema":"` + dialects + `2020-12/meta/format-assertion#x","format":"shoe-size"}`, unknown},
		"a meta-schema of a meta-schema": {strings.Replace(optional, dialects+"2020-12/schema", otherURL, 1),
			under + a + `shoe-size"}}}`, unknown},
		"unknown, annotated":    {annotating, under + a + `shoe-size"}}}`, ""},
		"unknown, 2020-12":      {"", `{` + draft2020 + a + `shoe-size"}}}`, ""},
		"unknown, 2019-09":      {"", `{"$schema":"` + dialects + `2019-09/schema",` + a + `shoe-size"}}}`, ""},
		"unknown, draft-07":     {"", `{` + a + `shoe-size"}}}`, ""},
		"allOf that is no list": {asserting, under + `"properties":{"a":{"allOf":1}}}`, unusable},
		// The schemas around it and behind a $ref keep their own rule, for format
		// and for what is a schema at all.
		"behind a $ref":                 {asserting, `{` + draft2020 + `"$ref":"` + childURL + `"}`, unknown + `/properties/a": "shoe-size", in "https://schemas.invalid/child.json"`},
		"embedded in 2020-12":           {asserting, `{` + draft2020 + `"$defs":{"x":{` + embedded + a + `shoe-size"}}}},"$ref":"#/$defs/x"}`, unknown},
		"embedded in draft-07":          {asserting, `{"definitions":{"x":{` + embedded + a + `shoe-size"}}}},"allOf":[{"$ref":"#/definitions/x"}]}`, unknown},
		"embedded in draft-07, no list": {asserting, `{"definitions":{"x":{` + embedded + `"prefixItems":5}}}`, unusable},
		"2020-12 beside it":             {asserting, `{` + draft2020 + `"$defs":{"x":{` + embedded + a + `ipv4"}}}},` + a + `shoe-size"}}}`, ""},
		"draft-07 beside it":            {asserting, `{"definitions":{"x":{` + embedded + a + `ipv4"}}}},` + a + `shoe-size"}}}`, ""},
		"behind a $ref, no $schema":     {asserting, `{"items":[{"$ref":"` + childURL + `"}]}`, unknown},
		"behind a $ref, odd $id":        {asserting, `{"$id":"#-","allOf":[{"$ref":"` + childURL + `"}]}`, unknown},
		"the name with an escape": {strings.Replace(asserting, "format-assertion", `format\u002dassertion`, 1),
			under + a + `shoe-size"}}}`, unknown},
		"draft-04 in no place for a schema": {asserting, `{"definitions":{"old":{"id":"https://schemas.invalid/o1",` + exclusive + `}},
			"components":{"w":{"definitions":{"old":{"id":"https://schemas.invalid/o2",` + exclusive + `}}}},
			"allOf":[{"$ref":"#/components/w"},{"$ref":"` + childURL + `"}]}`, unknown + `/properties/a": "shoe-size", in "https://schemas.invalid/child.json"`},
		"2019-09 that names it with false": {`{"$schema":"` + dialects + `2019-09/schema","$vocabulary":{"` + dialects + `2019-09/vocab/core":true,"` +
			dialects + `2019-09/vocab/applicator":true,"` + dialects + `2020-12/vocab/format-assertion":false}}`, under + a + `shoe-size"}}}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			// An id with a fragment is the same document.
			const withFragment = rootURL + "#"
			load := serve(map[string]string{rootURL: tc.schema, withFragment: tc.schema, metaURL: tc.meta, childURL: under + a + `shoe-size"}}}`,
				"https://schemas.invalid/idn.json": under + a + `idn-email"}}}`,
				otherURL:                           `{` + draft2020 + `"$vocabulary":{"` + dialects + `2020-12/vocab/core":true}}`}, nil)
			for _, checkFormat := range []bool{false, true} {
				for _, id := range []string{rootURL, withFragment} {
					v, err := New(map[string]interface{}{"a": "12", "format": "2026-01-01"}, load, checkFormat)
					if err != nil {
						t.Fatal(err)
					}
					err = v.Validate(id)
					if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, ErrMismatch) != (tc.want == fails)) {
						t.Errorf("checkFormat %v, %s: err = %v, want %q", checkFormat, id, err, tc.want)
					}
				}
			}
		})
	}

	// checkFormat holds for the 2020-12 schema around one under format-assertion.
	for _, checkFormat := range []bool{false, true} {
		v, _ := New(map[string]interface{}{"a": "12"}, serve(map[string]string{metaURL: asserting,
			rootURL: `{` + draft2020 + `"$defs":{"x":{` + embedded + `"format":"date"}},` + a + `date"}}}`}, nil), checkFormat)
		if err := v.Validate(rootURL); errors.Is(err, ErrMismatch) != checkFormat {
			t.Errorf("2020-12 around it, checkFormat %v: err = %v", checkFormat, err)
		}
	}

	// The first answer for a document is the one that counts, with checkFormat too.
	for _, checkFormat := range []bool{false, true} {
		v, _ := New(nil, serve(map[string]string{metaURL: asserting, rootURL: under + a + `date"}}}`, rootURL + "#/properties/a": under + `"format":"shoe-size"}`,
			childURL: `{` + draft2020 + `"format":"shoe-size","allOf":[{"$ref":"` + rootURL + `#/properties/a"}]}`}, nil), checkFormat)
		for _, id := range []string{rootURL, rootURL + "#/properties/a", childURL} {
			if err := v.Validate(id); err != nil {
				t.Errorf("checkFormat %v, %s: %v", checkFormat, id, err)
			}
		}
	}
}

// 2020-12 Core §8.1.2: the value of a vocabulary "has no impact if the
// implementation understands the vocabulary". 2019-09 Core §8.1.2 gives false a meaning
// only for one that does not recognize it, except for format (Validation §7.2.2). In
// both, one that is not listed is not in use, and without the core vocabulary nothing
// changes.
func TestValidate_VocabularyValues(t *testing.T) {
	const metaURL = "https://schemas.invalid/meta"
	for _, tc := range []struct{ draft, vocabulary, breaks, want string }{ // a rule of the vocabulary that the schema or the document breaks, and the error
		{"2020-12", "validation", `"required":["b"]`, `required`},
		{"2020-12", "applicator", `"properties":{"a":false}`, `"/a": not allowed`},
		{"2020-12", "unevaluated", `"unevaluatedProperties":false`, `"/a": not allowed`},
		{"2020-12", "format-assertion", `"$ref":"#/$defs/x","$defs":{"x":{"format":"no-such-format"}}`, `format not supported`},
		{"2020-12", "format-annotation", `"format":5`, `at '/format'`},
		{"2020-12", "meta-data", `"title":5`, `/title`},
		{"2020-12", "content", `"contentEncoding":5`, `/contentEncoding`},
		{"2019-09", "validation", `"required":["b"]`, `required`},
		{"2019-09", "applicator", `"properties":{"a":false}`, `"/a": not allowed`},
		{"2019-09", "format", `"format":5`, `at '/format'`},
		{"2019-09", "meta-data", `"title":5`, `/title`},
		{"2019-09", "content", `"contentEncoding":5`, `/contentEncoding`},
	} {
		for values, refused := range map[string]bool{"true true": true, "true false": tc.vocabulary != "format", "true absent": false, "false false": false} {
			core, value, _ := strings.Cut(values, " ")
			prefix := `"https://json-schema.org/draft/` + tc.draft + `/vocab/`
			vocabs := prefix + `core":` + core
			if value != "absent" {
				vocabs += `,` + prefix + tc.vocabulary + `":` + value
			}
			v, err := New(map[string]interface{}{"a": "x"}, serve(map[string]string{
				metaURL: `{"$schema":"https://json-schema.org/draft/` + tc.draft + `/schema","$vocabulary":{` + vocabs + `}}`,
				rootURL: `{"$schema":"` + metaURL + `",` + tc.breaks + `}`}, nil), false)
			if err != nil {
				t.Fatal(err)
			}
			if err := v.Validate(rootURL); (err != nil) != refused || refused && !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s, core %s, %s %s: err = %v, want refused: %v, with %s", tc.draft, core, tc.vocabulary, value, err, refused, tc.want)
			}
		}
	}
}

// A schema under format-assertion does not change which other schemas of the
// document can be used, before it or after it, nor whose rules a resource inside
// them follows. Nor does the name of the vocabulary in a comment.
func TestValidate_AfterAFormatAssertionSchema(t *testing.T) {
	const metaURL, bareURL, firstURL = "https://schemas.invalid/meta", "https://schemas.invalid/bare", "https://schemas.invalid/first"
	const vocab = `"$vocabulary":{"https://json-schema.org/draft/2020-12/vocab/core":true,"`
	const draft04 = `"x":{"id":"https://schemas.invalid/x","$schema":"http://json-schema.org/draft-04/schema#","maximum":5,"exclusiveMaximum":true}`
	noPlace := `"definitions":{` + draft04 + `},"components":{"w":{"definitions":{` + strings.Replace(draft04, "invalid/x", "invalid/x2", 1) + `}}},"allOf":[{"$ref":"#/components/w"}]}`
	for name, tc := range map[string]struct {
		schema string
		usable bool
	}{
		"draft-04 in no place for a schema": {`{` + noPlace, true},
		"the same, the vocabulary in a comment": {`{"$comment":"https://json-schema.org/draft/2020-12/vocab/format-assertion\":true, \"$schema\":\"https://json-schema.org/draft/2020-12/meta/format-assertion",` +
			noPlace, true},
		"draft-04 embedded in draft-07": {`{"definitions":{` + draft04 + `},"allOf":[{"$ref":"#/definitions/x"}]}`, true},
		"an unknown format beside it": {`{"definitions":{` + draft04 + `,"y":{"$id":"https://schemas.invalid/y","$schema":"` + metaURL + `","format":"shoe-size"}},
			"allOf":[{"$ref":"#/definitions/y"}]}`, false},
		"a known format beside it": {`{"definitions":{` + draft04 + `,"y":{"$id":"https://schemas.invalid/y","$schema":"` + metaURL + `","format":"date"}},
			"allOf":[{"$ref":"#/definitions/x"},{"$ref":"#/definitions/y"}]}`, true},
		"2020-12 embedded in draft-07, no list": {`{"definitions":{"x":{"$id":"https://schemas.invalid/x",` + draft2020 + `"prefixItems":5}}}`, false},
		"the vocabulary by its last part only":  {`{"$schema":"` + bareURL + `","format":"date"}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			load := serve(map[string]string{
				rootURL:  tc.schema,
				firstURL: `{"$schema":"` + metaURL + `"}`,
				metaURL:  `{` + draft2020 + vocab + `https://json-schema.org/draft/2020-12/vocab/format-assertion":true}}`,
				bareURL:  `{` + draft2020 + vocab + `format-assertion":true}}`,
			}, nil)
			for _, order := range [][]string{{firstURL, rootURL}, {rootURL, firstURL}} {
				v, err := New(nil, load, false)
				if err != nil {
					t.Fatal(err)
				}
				for _, id := range order {
					if err := v.Validate(id); (err == nil) != (tc.usable || id == firstURL) {
						t.Errorf("%s in %v: err = %v, want usable: %v", id, order, err, tc.usable || id == firstURL)
					}
				}
			}
		})
	}
}

// A format is found wherever a subschema can stand, and what is refused once is
// refused again: by the same id and by another that leads to it.
func TestValidate_FormatAssertionInEveryPlace(t *testing.T) {
	const s, dialects = "https://schemas.invalid/", "https://json-schema.org/draft/"
	vocabs := func(draft string, names ...string) string {
		out := `{"$schema":"` + dialects + draft + `/schema","$vocabulary":{"` + dialects + draft + `/vocab/core":true`
		for _, name := range names {
			out += `,"` + dialects + draft + `/vocab/` + name + `":true`
		}
		return out + `}}`
	}
	const bad = `{"format":"shoe-size"}`
	for _, schema := range []string{
		bad, `{"not":` + bad + `}`, `{"allOf":[` + bad + `]}`, `{"anyOf":[true,` + bad + `]}`, `{"oneOf":[true,` + bad + `]}`,
		`{"if":` + bad + `,"then":true}`, `{"if":true,"then":` + bad + `}`, `{"if":{"type":"null"},"else":` + bad + `}`,
		`{"properties":{"a":` + bad + `}}`, `{"patternProperties":{"a":` + bad + `}}`, `{"additionalProperties":` + bad + `}`,
		`{"propertyNames":` + bad + `}`, `{"dependentSchemas":{"a":` + bad + `}}`, `{"unevaluatedProperties":` + bad + `}`,
		`{"items":` + bad + `}`, `{"prefixItems":[` + bad + `]}`, `{"contains":` + bad + `}`, `{"unevaluatedItems":` + bad + `}`,
		`{"$ref":"#/$defs/a","$defs":{"a":` + bad + `}}`, `{"$dynamicRef":"#/$defs/a","$defs":{"a":` + bad + `}}`,
		`{"$dynamicRef":"#a","$defs":{"a":{"$dynamicAnchor":"a","format":"shoe-size"}}}`,
		// Only through what a $dynamicRef of another document can lead to.
		`{"$defs":{"a":{"$dynamicAnchor":"a","format":"shoe-size"}}}`,
		`{"allOf":[{"properties":{"b":true}}],"$defs":{"a":{"$dynamicAnchor":"a","items":` + bad + `}}}`,
	} {
		load := serve(map[string]string{
			s + "meta": vocabs("2020-12", "applicator", "unevaluated", "validation", "format-assertion"),
			s + "a":    strings.Replace(schema, `{`, `{"$schema":"`+s+`meta",`, 1), s + "b": `{"allOf":[{"$ref":"a"}]}`,
		}, nil)
		for _, checkFormat := range []bool{false, true} {
			v, _ := New(nil, load, checkFormat)
			for _, id := range []string{"a", "a", "b", "b", "a"} {
				if err := v.Validate(s + id); err == nil || !strings.Contains(err.Error(), "format not supported") || !strings.Contains(err.Error(), `"shoe-size"`) {
					t.Errorf("checkFormat %v, %s: %s: err = %v, want the unknown format", checkFormat, id, schema, err)
				}
			}
		}
	}

	// An id of a part leads to the anchors around it, the second time too.
	const part = s + "a#/$defs/b"
	v, _ := New(nil, serve(map[string]string{s + "meta": vocabs("2020-12", "applicator", "format-assertion"),
		part: `{"$schema":"` + s + `meta","$defs":{"a":{"$dynamicAnchor":"a","format":"shoe-size"},"b":{}}}`}, nil), false)
	for range 2 {
		if err := v.Validate(part); err == nil || !strings.Contains(err.Error(), "format not supported") {
			t.Errorf("%s: err = %v, want the unknown format", part, err)
		}
	}

	// Of 2019-09, which refuses no format.
	const mail = `{"format":"idn-email"}`
	for _, schema := range []string{
		`{"properties":{"a":{"items":` + mail + `}}}`, `{"properties":{"a":{"items":[` + mail + `]}}}`,
		`{"properties":{"a":{"items":[true],"additionalItems":` + mail + `}}}`,
		`{"properties":{"a":{"items":{"$recursiveRef":"#"}}},"format":"idn-email"}`,
	} {
		v, _ := New(map[string]interface{}{"a": []string{"x", "x"}}, serve(map[string]string{
			s + "meta": vocabs("2019-09", "applicator", "format"), s + "a": strings.Replace(schema, `{`, `{"$schema":"`+s+`meta",`, 1)}, nil), false)
		if err := v.Validate(s + "a"); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: err = %v, want ErrMismatch", schema, err)
		}
	}
}

// appendLocations and appendNext go through a compiled schema by the types and two
// names of fields that the pinned version of the evaluator has. When an update makes
// this fail, decide for each new type whether it can hold a schema, here and there.
func TestValidate_WhatACompiledSchemaHolds(t *testing.T) {
	inner := &jsonschema.Schema{Location: "inner"}
	inners := []*jsonschema.Schema{inner}
	holders := map[string][]any{ // a type of a field, and values of it that hold inner
		"*jsonschema.Schema":                       {inner},
		"*jsonschema.DynamicRef":                   {&jsonschema.DynamicRef{Ref: inner}},
		"[]*jsonschema.Schema":                     {inners},
		"map[string]*jsonschema.Schema":            {map[string]*jsonschema.Schema{"a": inner}},
		"map[jsonschema.Regexp]*jsonschema.Schema": {map[jsonschema.Regexp]*jsonschema.Schema{regexp.MustCompile("a"): inner}},
		// What their type does not tell is by the comments in the evaluator.
		"AdditionalProperties interface {}":    {inner},
		"Items interface {}":                   {inner, inners},
		"AdditionalItems interface {}":         {inner},
		"Dependencies map[string]interface {}": {map[string]any{"a": inner}},
	}
	others := map[string]bool{ // that hold none
		"bool": true, "int": true, "string": true, "*bool": true, "*int": true, "*big.Rat": true, "[]string": true, "map[string][]string": true,
		"jsonschema.urlPtr": true, "*jsonschema.Types": true, "*jsonschema.Enum": true, "*jsonschema.Format": true,
		"*jsonschema.Decoder": true, "*jsonschema.MediaType": true, "Pattern jsonschema.Regexp": true,
		"Const *interface {}": true, "Default *interface {}": true, "Examples []interface {}": true,
		"Extensions []jsonschema.SchemaExt": true, // of vocabularies that New does not register
	}
	var reaches func(from reflect.Type) bool // whether a value of the type can hold a schema, as far as types tell
	reaches = func(from reflect.Type) bool {
		switch from.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array:
			return from == schemaType || reaches(from.Elem())
		case reflect.Map:
			return reaches(from.Key()) || reaches(from.Elem())
		case reflect.Struct:
			for i := range from.NumField() {
				if reaches(from.Field(i).Type) {
					return true
				}
			}
		}
		return false
	}

	seen := map[string]bool{}
	for _, holder := range []reflect.Type{schemaType.Elem(), dynamicRefType.Elem()} {
		for i := range holder.NumField() {
			field := holder.Field(i)
			name := field.Type.String()
			if strings.Contains(name, "interface {}") || strings.HasSuffix(name, "Regexp") || strings.HasSuffix(name, "SchemaExt") {
				name = field.Name + " " + name // the type does not tell what it holds
			}
			seen[name] = true
			values, holds := holders[name]
			if holds == others[name] || others[name] && reaches(field.Type) {
				t.Errorf("%s.%s: whether a %s holds a schema is not known", holder, field.Name, name)
			}
			for _, value := range values {
				around := reflect.New(holder).Elem()
				if !field.IsExported() {
					continue // resource and dynamicAnchors, below
				}
				around.Field(i).Set(reflect.ValueOf(value))
				if got := appendLocations(nil, around); !slices.Equal(got, []string{"inner"}) {
					t.Errorf("%s.%s with a %T: appendLocations finds %q", holder, field.Name, value, got)
				}
			}
		}
	}
	for name := range holders {
		if !seen[name] {
			t.Errorf("no field is a %s any more", name)
		}
	}
	for name := range others {
		if !seen[name] {
			t.Errorf("no field is a %s any more", name)
		}
	}
	// A new one that is no keyword, like these, may lead to a schema by another way.
	private := map[string]bool{"up": true, "resource": true, "dynamicAnchors": true, "allPropsEvaluated": true, "allItemsEvaluated": true, "numItemsEvaluated": true}
	for i := range schemaType.Elem().NumField() {
		if field := schemaType.Elem().Field(i); !field.IsExported() && !private[field.Name] {
			t.Errorf("%s: a private field that appendNext may have to follow", field.Name)
		}
	}
	for name, want := range map[string]reflect.Type{"resource": schemaType, "dynamicAnchors": reflect.TypeFor[map[string]*jsonschema.Schema]()} {
		if field, ok := schemaType.Elem().FieldByName(name); !ok || field.Type != want {
			t.Errorf("%s is a %v, want a %v", name, field.Type, want)
		}
	}
}

// A part with a $schema of its own has format checked as that one says, also in no
// place for a schema and when a $ref leads into its middle.
func TestValidate_APartWithItsOwnSchema(t *testing.T) {
	const s, vocab = "https://schemas.invalid/", "https://json-schema.org/draft/2020-12/vocab/"
	const meta = `{` + draft2020 + `"$vocabulary":{"` + vocab + `core":true,"` + vocab + `applicator":true,"` + vocab + `format-assertion":true}}`
	const asserting, plain = `"$schema":"` + s + `meta"`, `"$schema":"https://json-schema.org/draft/2020-12/schema"`
	const draft07, draft04 = `"$schema":"http://json-schema.org/draft-07/schema#"`, `"$schema":"http://json-schema.org/draft-04/schema#"`
	const gone, bare, odd = `"$schema":"` + s + `gone"`, `"$schema":"` + s + `bare"`, `"$schema":"` + s + `odd"`
	const refused, unusable, missing = `"/a": format`, "format not supported", `failed to load schema "` + s + `gone"`
	for _, tt := range []struct {
		name, whole, part, format string
		want, wantChecked         string // with checkFormat
	}{
		{"asserting in plain", plain, `"$id":"y",` + asserting, "date", refused, refused},
		{"asserting in plain, idn-email", plain, `"$id":"y",` + asserting, "idn-email", refused, refused},
		{"asserting in plain, unknown", plain, `"$id":"y",` + asserting, "shoe-size", unusable, unusable},
		{"draft-07 in plain", plain, `"$id":"y",` + draft07, "date", refused, refused},
		{"draft-04 in plain", plain, `"id":"y",` + draft04, "date", refused, refused},
		{"draft-07 in asserting, unknown", asserting, `"$id":"y",` + draft07, "shoe-size", "", ""},
		{"plain in draft-07", draft07, `"$id":"y",` + plain, "date", "", refused},
		{"plain in no $schema", `"title":""`, `"$id":"y",` + plain, "date", "", refused},
		{"plain in asserting", asserting, `"$id":"y",` + plain, "date", "", refused},
		// Here the part has no $schema of its own.
		{"no id", plain, draft07, "date", "", refused},
		{"no id in no $schema", `"title":""`, plain, "date", refused, refused},
		{"$id in draft-04", plain, `"$id":"y",` + draft04, "date", "", refused},
		{"id of a fragment only", plain, `"$id":"#y",` + draft07, "date", "", refused},
		{"beside a $ref in draft-07", plain, `"$ref":"#/components","$id":"y",` + draft07, "date", "", refused},
		{"a $ref beside the format in draft-07", draft07, draft07, `date","$ref":"#`, "", ""},
		// Only an id makes the part's $schema count, and only a format needs it.
		{"no id, a $schema that nobody has", draft07, gone, "date", refused, refused},
		{"a $schema that nobody has", draft07, `"$id":"y",` + gone, "date", missing, missing},
		{"a $schema that nobody has, no format", draft07, `"$id":"y",` + gone, `"},"x":{"title":"`, "", ""},
		// Under a vocabulary, which draft-04 does not have, id is no id.
		{"id, a vocabulary nobody knows", plain, `"id":"y",` + odd, "date", "", refused},
		{"$id, a vocabulary nobody knows", plain, `"$id":"y",` + odd, "date", "unsupported vocabulary", "unsupported vocabulary"},
		// A meta-schema without $schema follows the draft around the part.
		{"a bare meta-schema in 2020-12", plain, `"$id":"y",` + bare, "idn-email", refused, refused},
		{"a bare meta-schema in 2020-12, beside a $ref", plain, `"$ref":"#/components","$id":"y",` + bare, "date", refused, refused},
		{"a bare meta-schema in draft-07", draft07, `"$id":"y",` + bare, "idn-email", "", ""},
	} {
		load := serve(map[string]string{s + "meta": meta, s + "bare": strings.Replace(meta, draft2020, "", 1),
			s + "odd": strings.Replace(meta, vocab+"applicator", s+"vocab", 1), rootURL: `{` + tt.whole + `,"properties":{"a":{"$ref":"#/components/a~1~0%25/1/x"}},
			"components":{"a/~%":[{},{` + tt.part + `,"x":{"format":"` + tt.format + `"}}]}}`}, nil)
		for checkFormat, want := range map[bool]string{false: tt.want, true: tt.wantChecked} {
			v, _ := New(map[string]interface{}{"a": "x"}, load, checkFormat)
			err := v.Validate(rootURL)
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s, checkFormat %v: err = %v, want %q", tt.name, checkFormat, err, want)
			}
		}
	}

	// One bare meta-schema can stand for two drafts.
	const x = `","$schema":"` + s + `bare","properties":{"a":{"format":"idn-email"}}}`
	in2020, in07 := rootURL+"#/$defs/new", rootURL+"#/$defs/old/definitions/x"
	twoDrafts := `{` + plain + `,"$defs":{"new":{"$id":"new` + x + `,"old":{"$id":"old",` + draft07 + `,"definitions":{"x":{"$id":"x` + x + `}}}}`
	for _, ids := range [][]string{{in2020, in07}, {in07, in2020}} {
		v, _ := New(map[string]interface{}{"a": "x"}, serve(map[string]string{s + "bare": strings.Replace(meta, draft2020, "", 1), in2020: twoDrafts, in07: twoDrafts}, nil), false)
		for _, id := range ids {
			if err := v.Validate(id); errors.Is(err, ErrMismatch) != (id == in2020) || id == in07 && err != nil {
				t.Errorf("%s of %q: err = %v", id, ids, err)
			}
		}
	}

	// Which of two $refs the evaluator follows first is random. The answer is not,
	// and a format beside the schemas that apply does not count.
	twoRefs := func(first, second, part string) string {
		return `{"properties":{"p":{"$ref":"#/components/g` + first + `"},"a":{"$ref":"#/components/g/definitions/y/properties/` + second + `"}},
			"components":{"g":{"definitions":{"y":{"$id":"y",` + part + `,"properties":{"x":{"format":"shoe-size"},"z":{}}}}}}}`
	}
	for schema, want := range map[string]string{
		twoRefs("/definitions/y", "x", plain): "", twoRefs("/definitions/y", "x", asserting): unusable, twoRefs("", "z", asserting): "",
	} {
		for range 100 {
			v, _ := New(map[string]interface{}{"a": "x"}, serve(map[string]string{s + "meta": meta, rootURL: schema}, nil), true)
			err := v.Validate(rootURL)
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Fatalf("two $refs, %s: err = %v, want %q", schema, err, want)
			}
		}
	}
}

// A fragment names a part whose $dynamicRef leads to another part of the document,
// and each document is asked for once.
func TestValidate_FormatBehindADynamicRef(t *testing.T) {
	const s, vocab = "https://schemas.invalid/", "https://json-schema.org/draft/2020-12/vocab/"
	const id = s + "a#/$defs/in"
	for _, checkFormat := range []bool{false, true} {
		var asked []string
		v, _ := New(map[string]interface{}{"a": "x"}, serve(map[string]string{
			s + "meta": `{` + draft2020 + `"$vocabulary":{"` + vocab + `core":true,"` + vocab + `applicator":true,"` + vocab + `format-assertion":true}}`,
			id:         `{"$schema":"` + s + `meta","$defs":{"in":{"$ref":"tree"},"n":{"$dynamicAnchor":"node","format":"idn-email"}}}`,
			s + "tree": `{` + draft2020 + `"$dynamicAnchor":"node","properties":{"a":{"$dynamicRef":"#node"}}}`}, &asked), checkFormat)
		if err := v.Validate(id); !errors.Is(err, ErrMismatch) || !strings.Contains(err.Error(), `"/a": format`) {
			t.Errorf("checkFormat %v: err = %v, want the format", checkFormat, err)
		}
		if len(asked) != 3 {
			t.Errorf("checkFormat %v: asked for %q, want each once", checkFormat, asked)
		}
	}
}

// Whether a $ref leads to a resource inside its document, in no place for a schema,
// or to another document depends on what the evaluator sees first, and it goes
// through properties in random order. The schema can be used either way.
func TestValidate_AnIDInNoPlaceForASchema(t *testing.T) {
	const s, vocab = "https://schemas.invalid/", "https://json-schema.org/draft/2020-12/vocab/"
	const inside = `"components":{"x":{"$id":"other"}},"properties":{"p":{"$ref":"#/components/x"},"q":{"allOf":[{"$ref":"other"}]}}}`
	down := errors.New("down")
	docs := map[string]string{
		s + "meta":      `{` + draft2020 + `"$vocabulary":{"` + vocab + `core":true,"` + vocab + `applicator":true,"` + vocab + `format-assertion":true}}`,
		s + "asserting": `{"$schema":"` + s + `meta",` + inside,
		s + "draft-07":  `{` + inside,
	}
	for _, served := range []bool{true, false} {
		for range 100 {
			v, _ := New(nil, func(url string) ([]byte, error) {
				if doc, ok := docs[url]; ok {
					return []byte(doc), nil
				}
				if served {
					return []byte(`{}`), nil
				}
				return nil, down
			}, false)
			for _, id := range []string{s + "asserting", s + "draft-07"} {
				if err := v.Validate(id); err != nil && (served || !errors.Is(err, down)) {
					t.Fatalf("other served: %v: %s: err = %v", served, id, err)
				}
			}
		}
	}
}

// Two documents claim one $id: a resource in no place for a schema, and the one the
// loader has. Which of them a $ref leads to is random, but what is wrong by both
// never passes.
func TestValidate_TwoDocumentsWithOneID(t *testing.T) {
	const s, vocab = "https://schemas.invalid/", "https://json-schema.org/draft/2020-12/vocab/"
	draft04 := func(id string) string {
		return `{"id":"` + id + `","$schema":"http://json-schema.org/draft-04/schema#","maximum":5,"exclusiveMaximum":true}`
	}
	load := serve(map[string]string{
		s + "meta":  `{` + draft2020 + `"$vocabulary":{"` + vocab + `core":true,"` + vocab + `applicator":true,"` + vocab + `format-assertion":true}}`,
		s + "other": `{"$schema":"` + s + `meta","format":"idn-hostname"}`,
		rootURL: `{"definitions":{"x":` + draft04("x") + `},"components":{"x":{"$id":"other","type":"number"},"w":{"definitions":{"x":` + draft04("x2") + `}}},
			"properties":{"p":{"$ref":"#/components/x"},"q":{"allOf":[{"$ref":"other"}]},"r":{"$ref":"#/components/w"}}}`,
	}, nil)
	for range 200 {
		v, _ := New(map[string]interface{}{"q": "-a"}, load, false)
		if err := v.Validate(rootURL); err == nil {
			t.Fatal("a string that is no host name passed")
		}
	}
}

// Each schema costs the same whatever others the credential names, under
// format-assertion and elsewhere.
func TestValidate_CostPerSchema(t *testing.T) {
	const metaURL = "https://schemas.invalid/meta"
	const dialect = "https://json-schema.org/draft/2020-12/vocab/"
	docs := map[string]string{metaURL: `{` + draft2020 + `"$vocabulary":{"` + dialect + `core":true,"` + dialect + `applicator":true,"` + dialect + `format-assertion":true}}`}
	const under = `{"$schema":"` + metaURL + `",`
	members := make([]string, 200)
	for i := range members {
		members[i] = fmt.Sprintf(`"p%d":{"format":"idn-email"}`, i)
	}
	docs["https://schemas.invalid/large"] = under + `"properties":{` + strings.Join(members, ",") + `}}`
	const firstURL = "https://schemas.invalid/first" // with it, settleFormats has work to do
	docs[firstURL] = `{` + draft2020 + `"format":"shoe-size"}`
	for i := range 40 {
		at := func(kind string) string { return fmt.Sprintf("https://schemas.invalid/%s%d", kind, i) }
		docs[at("asserting")] = under + `"properties":{"a":{"format":"date"},"b":{"items":{"format":"idn-hostname"}}}}`
		docs[at("chain")] = fmt.Sprintf(`{"properties":{"a":{"$ref":"chain%d"}}}`, i+1)
		docs[at("asserting-chain")] = under + fmt.Sprintf(`"properties":{"a":{"$ref":"asserting-chain%d"}}}`, i+1)
		docs[at("shared")] = under + `"properties":{"a":{"$ref":"large"}}}`
		docs[at("large#/properties/p")] = docs["https://schemas.invalid/large"]
	}
	docs["https://schemas.invalid/chain40"], docs["https://schemas.invalid/asserting-chain40"] = `{"allOf":[{"$ref":"large"}]}`, under+`"format":"idn-email"}`
	for kind, most := range map[string]float64{
		"asserting": 5, "asserting-chain": 5,
		"chain": 2, "shared": 2, "large#/properties/p": 3,
	} {
		for _, checkFormat := range []bool{false, true} {
			allocs := func(n int) float64 {
				ids := []string{firstURL}
				for i := range n {
					ids = append(ids, fmt.Sprintf("https://schemas.invalid/%s%d", kind, 40-n+i))
				}
				return testing.AllocsPerRun(1, func() {
					v, err := New(nil, serve(docs, nil), checkFormat)
					if err != nil {
						t.Fatal(err)
					}
					for _, id := range ids {
						if err := v.Validate(id); err != nil {
							t.Fatal(err)
						}
					}
				})
			}
			if ten, forty := allocs(10), allocs(40); forty > most*ten {
				t.Errorf("checkFormat %v, %s: allocations grew from %.0f to %.0f, want at most %.0f times as many", checkFormat, kind, ten, forty, most)
			}
		}
	}
}

// The cost of a schema grows with its size.
func TestValidate_CostOfASchema(t *testing.T) {
	allocated := func(n int) uint64 {
		anchors, members := make([]string, n), make([]string, n)
		for i := range n {
			anchors[i], members[i] = fmt.Sprintf(`"d%d":{"$dynamicAnchor":"n%d"}`, i, i), fmt.Sprintf(`"p%d":{}`, i)
		}
		schema := `{` + draft2020 + `"format":"shoe-size","$defs":{` + strings.Join(anchors, ",") + `},"properties":{` + strings.Join(members, ",") + `}}`
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if err := validate(t, schema, `{}`); err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	allocated(1) // what is set up once
	if few, many := allocated(250), allocated(2000); many > 12*few {
		t.Errorf("allocated bytes grew from %d to %d, want at most 12 times as many", few, many)
	}
}

// A name is looked up where a schema applies it, and once.
func TestValidate_CostOfAFormatName(t *testing.T) {
	allocs := func(member func(i int) string) float64 {
		members := make([]string, 200)
		for i := range members {
			members[i] = member(i)
		}
		schema := `{` + draft2020 + `"properties":{"a":{"enum":[{"format":"other"},` + strings.Join(members, ",") + `]},"b":{"allOf":[` + strings.Join(members, ",") + `]}}}`
		return testing.AllocsPerRun(1, func() {
			if err := validate(t, schema, `{}`); err != nil {
				t.Fatal(err)
			}
		})
	}
	none := allocs(func(int) string { return `{"title":"date"}` })
	for kind, member := range map[string]func(i int) string{
		"one name":          func(int) string { return `{"format":"date"}` },
		"names not applied": func(i int) string { return fmt.Sprintf(`{"const":{"format":"n%d"}}`, i) },
	} {
		if got := allocs(member); got > 1.3*none {
			t.Errorf("%s: %.0f allocations, %.0f without format, want at most 1.3 times as many", kind, got, none)
		}
	}
}

// Every document goes through the caller's function once, under the id the
// credential writes.
func TestValidate_WhatTheLoaderIsAsked(t *testing.T) {
	const refURL, id = "https://schemas.invalid/person.json", rootURL + "#/definitions/strict"
	var asked []string
	v, err := New(map[string]interface{}{"a": 1}, serve(map[string]string{
		id:     `{"definitions":{"strict":{"$ref":"person.json"}}}`,
		refURL: `{"$schema":"http://json-schema.org/draft-07/schema#","required":["name"]}`,
	}, &asked), false)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := v.Validate(id); err == nil || !strings.Contains(err.Error(), `required "name"`) {
			t.Errorf("err = %v, want the fragment's schema applied", err)
		}
	}
	if err := v.Validate(refURL); !errors.Is(err, ErrMismatch) {
		t.Errorf("the $ref as an entry of its own: err = %v, want ErrMismatch", err)
	}
	if fmt.Sprint(asked) != fmt.Sprint([]string{id, refURL}) {
		t.Errorf("asked for %q, want the id as written, then the $ref, once each", asked)
	}
	// Another fragment is another id, whatever the evaluator makes of it: it reads
	// /%61llOf/0 as /allOf/0. One with a wrong index is asked for before it is refused.
	for _, next := range []string{rootURL + "#/allOf/0", rootURL + "#/%61llOf/0", rootURL + "#/allOf/00", rootURL + "#"} {
		asked = nil
		v, _ := New(nil, serve(map[string]string{rootURL: `{"allOf":[{}]}`}, &asked), false)
		if err := v.Validate(rootURL); err != nil {
			t.Fatal(err)
		}
		if err := v.Validate(next); err == nil || fmt.Sprint(asked) != fmt.Sprint([]string{rootURL, next}) {
			t.Errorf("%s after the whole document: err = %v, asked for %q, want a refusal by the loader", next, err, asked)
		}
	}
	cause := errors.New("down")
	v, _ = New(nil, func(string) ([]byte, error) { return nil, cause }, false)
	if err := v.Validate(rootURL); !errors.Is(err, cause) {
		t.Errorf("err = %v, want the loader's error wrapped", err)
	}
	for _, id := range []string{"person.json", "/etc/hosts", "", "://"} {
		asked = nil
		v, _ := New(nil, serve(nil, &asked), false)
		if err := v.Validate(id); err == nil || asked != nil {
			t.Errorf("id %q: err = %v, asked for %q, want an error and no read", id, err, asked)
		}
	}
}

// The evaluator has the published drafts and would not ask for them, and a draft
// holds subschemas that accept everything.
func TestValidate_APublishedDraftIsAskedForToo(t *testing.T) {
	const draft = "http://json-schema.org/draft-07/schema"
	for _, id := range []string{draft, draft + "#", draft + "#/properties/default", "https://json-schema.org/draft/2020-12/schema"} {
		var asked []string
		v, _ := New(map[string]interface{}{"a": 1}, serve(nil, &asked), false)
		if err := v.Validate(id); err == nil || fmt.Sprint(asked) != fmt.Sprint([]string{id}) {
			t.Errorf("%s: err = %v, asked for %q, want a refusal by the loader", id, err, asked)
		}
	}
	// The evaluator keeps its own copy, whatever the loader has.
	const draft2020 = "https://json-schema.org/draft/2020-12/schema"
	for _, id := range []string{draft, draft2020} {
		v, _ := New(map[string]interface{}{"type": 1}, serve(map[string]string{id: `{"allOf":[],"format":"shoe-size"}`}, nil), false)
		if err := v.Validate(id); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s, which the loader answers for: err = %v, want ErrMismatch", id, err)
		}
	}
}

// RFC 6901 §4: array-index = %x30 / ( %x31-39 *(%x30-39) ).
func TestValidate_ArrayIndex(t *testing.T) {
	schema := `{"allOf":[` + strings.Repeat(`{},`, 10) + `{"required":["last"]}],"items":[{"allOf":[{}]}],
		"definitions":{"00":{"required":["zeros"]},"+1":{"required":["plus"]},"a/b~1":{"allOf":[{}]},"named":{"$id":"#name","required":["anchored"]},"ref":{"$ref":"#/allOf/010"}}}`
	const noIndex, notFound = "is no array index (RFC 6901 §4)", "not found"
	for fragment, want := range map[string]string{
		"/allOf/0":                      "",
		"/%61llOf/%30":                  "",
		"/allOf/10":                     `required "last"`,
		"/definitions/00":               `required "zeros"`,
		"/definitions/+1":               `required "plus"`,
		"/definitions/a~1b~01/allOf/0":  "",
		"/definitions/ref":              `required "last"`,     // what a schema refers to is its author's
		"name":                          `required "anchored"`, // no pointer
		"/allOf/00":                     `"00" ` + noIndex,
		"/allOf/010":                    `"010" ` + noIndex,
		"/allOf/%300":                   `"00" ` + noIndex,
		"%2FallOf%2F00":                 `"00" ` + noIndex,
		"/allOf/+0":                     `"+0" ` + noIndex,
		"/allOf/-0":                     `"-0" ` + noIndex,
		"/items/0/allOf/00":             `"00" ` + noIndex,
		"/items/00/allOf/0":             `"00" ` + noIndex,
		"/definitions/a~1b~01/allOf/00": `"00" ` + noIndex,
		"/allOf/-":                      notFound,
		"/allOf/":                       notFound,
		"/allOf/٠":                      notFound,
		"/allOf/11":                     notFound,
		"/allOf/99999999999999999999":   notFound,
		"/allOf/099999999999999999999":  notFound,
		"/nowhere/00":                   notFound,
	} {
		id := rootURL + "#" + fragment
		v, _ := New(map[string]interface{}{}, serve(map[string]string{id: schema}, new([]string)), false)
		if err := v.Validate(id); want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: err = %v, want %q", fragment, err, want)
		}
	}
	// The sender writes the index, so the error does not repeat a long one whole.
	id := rootURL + "#/allOf/" + strings.Repeat("0", 5000)
	v, _ := New(map[string]interface{}{}, serve(map[string]string{id: schema}, new([]string)), false)
	if err := v.Validate(id); err == nil || !strings.Contains(err.Error(), noIndex) || len(err.Error()) > 1000 {
		t.Errorf("a long index: err = %.300v, want it cut", err)
	}
}

// The index is held against the document that the evaluator uses: its own copy
// of a published draft, or else the first one returned for the URL, also when a
// $ref asked for it.
func TestValidate_ArrayIndexInTheDocumentInUse(t *testing.T) {
	const refURL, draft = "https://schemas.invalid/other.json", "http://json-schema.org/draft-07/schema#/properties/type/anyOf/"
	const array, object = `{"allOf":[{}]}`, `{"allOf":{"00":{}}}`
	for title, tc := range map[string]struct {
		schemas map[string]string
		first   string
		id      string
		refused bool
	}{
		"a draft":                        {map[string]string{draft + "00": `{}`}, "", draft + "00", true},
		"a draft, an index":              {map[string]string{draft + "0": `[]`}, "", draft + "0", false},
		"an array first":                 {map[string]string{rootURL: array, rootURL + "#/allOf/00": object}, rootURL, rootURL + "#/allOf/00", true},
		"an array first, asked by $ref":  {map[string]string{rootURL: `{"$ref":"` + refURL + `"}`, refURL: array, refURL + "#/allOf/00": object}, rootURL, refURL + "#/allOf/00", true},
		"an object first":                {map[string]string{rootURL: object, rootURL + "#/allOf/00": array}, rootURL, rootURL + "#/allOf/00", false},
		"an object first, asked by $ref": {map[string]string{rootURL: `{"$ref":"` + refURL + `"}`, refURL: object, refURL + "#/allOf/00": array}, rootURL, refURL + "#/allOf/00", false},
	} {
		v, _ := New(map[string]interface{}{}, serve(tc.schemas, new([]string)), false)
		if tc.first != "" {
			_ = v.Validate(tc.first) // allOf that is no array makes the whole unusable
		}
		err := v.Validate(tc.id)
		if refused := err != nil && strings.Contains(err.Error(), "is no array index"); refused != tc.refused {
			t.Errorf("%s: err = %v, want the index refused: %v", title, err, tc.refused)
		}
	}
}

func TestValidate_ErrMismatch(t *testing.T) {
	if err := validate(t, `{"required":["a"]}`, `{}`); !errors.Is(err, ErrMismatch) {
		t.Errorf("a document that does not conform: err = %v, want ErrMismatch", err)
	}
	const endless = `"definitions":{"x":{"$ref":"#/definitions/x"}},`
	for _, schema := range []string{
		`{`, `{"type":"strin"}`, `{"$ref":"#"}`, `{"$schema":"http://json-schema.org/draft-03/schema#"}`,
		`{` + endless + `"propertyNames":{"$ref":"#/definitions/x"}}`,
		// After more mismatches than an error lists.
		`{` + endless + `"properties":{"a":{"items":[` + strings.Repeat(`{"type":"string"},`, 11) + `{"$ref":"#/definitions/x"}]}}}`,
	} {
		if err := validate(t, schema, `{"a":[1,1,1,1,1,1,1,1,1,1,1,1]}`); err == nil || errors.Is(err, ErrMismatch) {
			t.Errorf("%s: err = %v, want an error that is not ErrMismatch", schema, err)
		}
	}
}

// What a sender alone can cost a verifier whose schema is trusted.
func TestValidate_HostileDocument(t *testing.T) {
	nested := func(levels int) string {
		return `{"a":` + strings.Repeat("[", levels) + strings.Repeat("]", levels) + `}`
	}
	if err := validate(t, `{}`, nested(63)); err != nil { // and the object around them
		t.Errorf("64 levels: %v", err)
	}
	var deep map[string]interface{}
	if err := json.Unmarshal([]byte(nested(64)), &deep); err != nil {
		t.Fatal(err)
	}
	if _, err := New(deep, nil, false); err == nil {
		t.Error("65 levels: no error")
	}

	// Each entry of credentialSchema costs one evaluation of the whole document,
	// the entries included, unless it names what the document conforms to.
	entries := make([]interface{}, 20_000)
	for i := range entries {
		entries[i] = map[string]interface{}{"id": rootURL}
	}
	v, err := New(map[string]interface{}{"credentialSchema": entries}, serve(map[string]string{
		rootURL: `{"properties":{"credentialSchema":{"items":{"required":["id"]}}}}`,
	}, nil), false)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for range entries {
		if err := v.Validate(rootURL); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("%d entries with one id took %v", len(entries), took)
	}
}

// The document holds personal data, and callers log errors.
func TestValidate_ErrorsHoldNoValueAndStayShort(t *testing.T) {
	const secret = "012345678901"
	for _, rule := range []string{`"type":"number"`, `"const":"x"`, `"enum":["x"]`, `"pattern":"^x"`, `"format":"date"`, `"maxLength":1`, `"not":{}`} {
		err := validate(t, `{"properties":{"a":{`+rule+`}}}`, `{"a":"`+secret+`"}`)
		if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "/a") {
			t.Errorf("%s: err = %v, want the place and not the value", rule, err)
		}
	}
	long := strings.Repeat("n", 100_000)
	members := make([]string, 200)
	for i := range members {
		members[i] = fmt.Sprintf(`"%s%d":1`, long[:5000], i)
	}
	doc := `{` + strings.Join(members, ",") + `}`
	for _, schema := range []string{
		`{"additionalProperties":{"type":"string"}}`, `{"additionalProperties":false}`, `{"required":["` + long + `"]}`,
		`{"type":"` + long + `"}`, `{"$ref":"` + long + `"}`, `{"pattern":"(` + long + `"}`,
	} {
		if err := validate(t, schema, doc); err == nil || len(err.Error()) > 4096 {
			t.Errorf("%.40s: error of %d bytes, want one under 4096", schema, len(fmt.Sprint(err)))
		}
	}
}

// A schema comes from the caller's loader, often as a remote host sent it.
func TestValidate_SchemaErrorsAreOneLine(t *testing.T) {
	for name, schema := range map[string]string{
		"a $ref with control bytes":        `{"$ref":"x\n\u001b[31mlevel=error"}`,
		"a pattern with control bytes":     `{"pattern":"(\n\u001b[31mlevel=error"}`,
		"a member name with control bytes": `{"C\n\u001b[31mlevel=error":{"a":1e999}}`,
		"a number of 5,000 digits":         `{"a":1` + strings.Repeat("0", 5000) + `}`,
	} {
		err := validate(t, schema, `{"a":1}`)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if text := err.Error(); len(text) > 1024 || strings.ContainsAny(text, "\n\x1b") {
			t.Errorf("%s: the error is %d bytes, %.200q; want one short line", name, len(text), text)
		}
	}
}
