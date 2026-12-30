package credschema

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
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
	v, err := New(m, serve(map[string]string{rootURL: schema}, nil))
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
		"format under 2020-12":          {`{` + draft2020 + `"properties":{"a":{"format":"email"}}}`, `{"a":"nobody"}`, `"/a": format`},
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

// Every document goes through the caller's function once, under the id the
// credential writes.
func TestValidate_WhatTheLoaderIsAsked(t *testing.T) {
	const refURL, id = "https://schemas.invalid/person.json", rootURL + "#/definitions/strict"
	var asked []string
	v, err := New(map[string]interface{}{"a": 1}, serve(map[string]string{
		id:     `{"definitions":{"strict":{"$ref":"person.json"}}}`,
		refURL: `{"$schema":"http://json-schema.org/draft-07/schema#","required":["name"]}`,
	}, &asked))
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
		v, _ := New(nil, serve(map[string]string{rootURL: `{"allOf":[{}]}`}, &asked))
		if err := v.Validate(rootURL); err != nil {
			t.Fatal(err)
		}
		if err := v.Validate(next); err == nil || fmt.Sprint(asked) != fmt.Sprint([]string{rootURL, next}) {
			t.Errorf("%s after the whole document: err = %v, asked for %q, want a refusal by the loader", next, err, asked)
		}
	}
	cause := errors.New("down")
	v, _ = New(nil, func(string) ([]byte, error) { return nil, cause })
	if err := v.Validate(rootURL); !errors.Is(err, cause) {
		t.Errorf("err = %v, want the loader's error wrapped", err)
	}
	for _, id := range []string{"person.json", "/etc/hosts", "", "://"} {
		asked = nil
		v, _ := New(nil, serve(nil, &asked))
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
		v, _ := New(map[string]interface{}{"a": 1}, serve(nil, &asked))
		if err := v.Validate(id); err == nil || fmt.Sprint(asked) != fmt.Sprint([]string{id}) {
			t.Errorf("%s: err = %v, asked for %q, want a refusal by the loader", id, err, asked)
		}
	}
	v, _ := New(map[string]interface{}{"type": 1}, serve(map[string]string{draft: `{}`}, nil))
	if err := v.Validate(draft); !errors.Is(err, ErrMismatch) {
		t.Errorf("a draft the loader answers for: err = %v, want ErrMismatch", err)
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
		v, _ := New(map[string]interface{}{}, serve(map[string]string{id: schema}, new([]string)))
		if err := v.Validate(id); want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: err = %v, want %q", fragment, err, want)
		}
	}
	// The sender writes the index, so the error does not repeat a long one whole.
	id := rootURL + "#/allOf/" + strings.Repeat("0", 5000)
	v, _ := New(map[string]interface{}{}, serve(map[string]string{id: schema}, new([]string)))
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
		v, _ := New(map[string]interface{}{}, serve(tc.schemas, new([]string)))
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
	if _, err := New(deep, nil); err == nil {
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
	}, nil))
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
