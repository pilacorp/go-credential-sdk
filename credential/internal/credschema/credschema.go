// Package credschema evaluates a document against the JSON Schemas it names. It
// reads each through the caller's function and puts no bound on what a schema
// costs, so that function must answer only for schemas the caller trusts. A
// document cannot nest deeper than 64 levels, nor have one id evaluated again
// once it passed; its size is the caller's to limit. Which entries of a
// credential count is the caller's to decide, too.
package credschema

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jsonpointer"
)

const (
	// maxDepth is the deepest nesting of objects and arrays in a document, as
	// for the JSON of a token (jose.MaxJSONDepth). The evaluator copies the
	// location of each mismatch, so the depth has to have a bound.
	maxDepth = 64
	// maxFailures is the most mismatches one error lists.
	maxFailures = 10
)

// ErrMismatch is the error for a document that does not conform to a schema.
// Any other error means that the schema could not be read or used: Failure and
// Indeterminate of VC JSON Schema §4.2.
var ErrMismatch = errors.New("credential validation failed")

// Load returns the bytes of the schema document at url: a schema the document
// names, or one that such a schema reaches by $ref or $schema.
type Load func(url string) ([]byte, error)

// Validator holds one document and the schemas read for it. It is for one
// goroutine.
type Validator struct {
	compiler    *jsonschema.Compiler
	load        Load
	checkFormat bool
	doc         any
	docs        map[string]any                // the schema documents of the evaluator but the published drafts, by URL without fragment
	formats     map[string]*jsonschema.Format // what knownFormat found, by name
	dialects    map[dialectKey]dialect        // what settleFormats asked for
	settle      bool                          // whether docs need settleFormats
	settled     map[string]bool               // the schemas settleFormats went through, by location
	anchored    map[string]bool               // the schemas with an id whose anchors it added, by location
	approved    map[string]bool               // what the caller's function answered for
	passed      map[*jsonschema.Schema]bool   // what doc conforms to
}

// New returns a Validator for doc. A schema that has no $schema is read as
// draft-07.
//
// format is checked under drafts 4, 6 and 7, and from 2019-09 on where the
// $vocabulary of the schema's meta-schema has format with the value true, or
// format-assertion in 2020-12, which the drafts' own schemas do not; with
// checkFormat, under every draft. JSON Schema Validation 2020-12 §7.2.1 wants
// such a switch and wants it off by default, as it is under the meta-schema of
// 2019-09 (§7.2.2). idn-email and idn-hostname are checked under either
// vocabulary only. Under format-assertion a schema cannot be used if it applies a
// format JSON Schema does not define and the evaluator does not know: itself, behind
// a $ref, or in a part with a $dynamicAnchor, used or not, of the same schema
// resource (2020-12 Core §4.3.5).
func New(doc map[string]interface{}, load Load, checkFormat bool) (*Validator, error) {
	// A document that was built, not parsed, holds Go types the evaluator does
	// not know.
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal the document: %w", err)
	}
	v := &Validator{load: load, checkFormat: checkFormat, docs: map[string]any{}, formats: map[string]*jsonschema.Format{},
		dialects: map[dialectKey]dialect{}, settled: map[string]bool{}, anchored: map[string]bool{},
		approved: map[string]bool{}, passed: map[*jsonschema.Schema]bool{}}
	if v.doc, err = decode(raw); err != nil {
		return nil, fmt.Errorf("failed to unmarshal the document: %w", err)
	}
	if deeperThan(v.doc, maxDepth) {
		return nil, fmt.Errorf("the document nests deeper than %d levels", maxDepth)
	}
	// Asked for what a schema names in $ref and $schema, but not for the drafts
	// published at json-schema.org, which are part of the evaluator.
	v.compiler = newCompiler(v.document)
	if checkFormat {
		v.compiler.AssertFormat()
	}
	return v, nil
}

// Validate evaluates the document against the schema at schemaID, a URL whose
// fragment, if any, selects a subschema.
func (v *Validator) Validate(schemaID string) error {
	// The evaluator would read a relative id as a file of the working directory.
	u, err := url.Parse(schemaID)
	if err != nil || !u.IsAbs() {
		return fmt.Errorf("schema %q is not a URL", errtext.Clip(schemaID))
	}
	if err := v.approve(schemaID); err != nil {
		return fmt.Errorf("failed to load schema %q: %w", errtext.Clip(schemaID), err)
	}
	if err := v.checkIndexes(schemaID, u.Fragment); err != nil {
		return fmt.Errorf("schema %q cannot be used: %w", errtext.Clip(schemaID), err)
	}
	schema, err := v.compiler.Compile(schemaID)
	if err == nil {
		err = v.settleFormats(schema)
	}
	if err != nil {
		if load, ok := errors.AsType[*jsonschema.LoadURLError](err); ok {
			return fmt.Errorf("failed to load schema %q: %w", errtext.Clip(load.URL), load.Err)
		}
		return fmt.Errorf("schema %q cannot be used: %s", errtext.Clip(schemaID), errtext.Line(err.Error()))
	}
	if v.passed[schema] {
		return nil
	}
	err = schema.Validate(v.doc)
	if mismatch, ok := errors.AsType[*jsonschema.ValidationError](err); ok {
		if isEndless(mismatch) {
			return fmt.Errorf("schema %q cannot be used: it refers to itself without end", errtext.Clip(schemaID))
		}
		return fmt.Errorf("%w: %s", ErrMismatch, describe(mismatch))
	}
	if err != nil {
		return err
	}
	v.passed[schema] = true
	return nil
}

// approve has the caller's function read the schema document at schemaID,
// unless it has answered for that id. The evaluator would not ask for a
// published draft, nor for another fragment of a document it has, and the author
// of the credential chooses the id: the draft-07 schema holds the subschema
// true, which everything conforms to.
func (v *Validator) approve(schemaID string) error {
	if v.approved[schemaID] {
		return nil
	}
	doc, err := v.read(schemaID)
	if err != nil {
		return err
	}
	v.approved[schemaID] = true
	url, _, _ := strings.Cut(schemaID, "#")
	err = v.compiler.AddResource(url, doc)
	if _, exists := errors.AsType[*jsonschema.ResourceExistsError](err); exists {
		return nil // a draft, or read before: the evaluator keeps the copy it has
	}
	if err == nil {
		v.docs[url] = doc
	}
	return err
}

// checkIndexes refuses a fragment, percent-decoded, that is a JSON Pointer and
// names a member of an array by a number not written as RFC 6901 §4 has it:
// digits without a leading zero. The evaluator reads "00" and "+0" as 0 too; it
// refuses what is no number itself. What a schema refers to is its author's, and
// is not checked.
func (v *Validator) checkIndexes(schemaID, fragment string) error {
	tokens, err := jsonpointer.ParseTokens(fragment)
	if err != nil {
		return nil // an anchor, or the evaluator reports it
	}
	at, _, _ := strings.Cut(schemaID, "#")
	doc, ok := v.docs[at]
	for _, token := range tokens {
		_, isArray := doc.([]any)
		isArray = isArray || !ok // a published draft, where no member has a number for a name
		_, notRead := strconv.Atoi(token)
		if _, isIndex := jsonpointer.ArrayIndex(token); isArray && !isIndex && notRead == nil {
			return fmt.Errorf("%q is no array index (RFC 6901 §4)", errtext.Clip(token))
		}
		doc, _ = jsonpointer.Child(doc, token)
	}
	return nil
}

// loaderFunc is a function as the evaluator's loader.
type loaderFunc func(url string) (any, error)

func (f loaderFunc) Load(url string) (any, error) { return f(url) }

// read returns the schema document at url from the caller's function.
func (v *Validator) read(url string) (any, error) {
	raw, err := v.load(url)
	if err != nil {
		return nil, err
	}
	doc, err := decode(raw)
	if err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	requireVocabularies(doc)
	v.findFormats(doc, true)
	return doc, nil
}

// document returns the schema document at url, which has no fragment. It asks
// the caller's function for it once.
func (v *Validator) document(url string) (any, error) {
	if doc, ok := v.docs[url]; ok {
		return doc, nil
	}
	v.approved[url] = true
	doc, err := v.read(url)
	if err != nil {
		return nil, err
	}
	v.docs[url] = doc
	return doc, nil
}

// requireVocabularies sets the vocabularies that doc, a meta-schema, lists with false
// to true, since the evaluator skips those with false: the value "has no impact if the
// implementation understands the vocabulary" (2020-12 Core §8.1.2), and 2019-09 (Core
// §8.1.2) uses it only for one that does not recognize it. Format of 2019-09 stays: there
// false means no check by default (Validation §7.2.2). One that is not listed stays out.
// Without the core vocabulary nothing changes: §8 leaves the behaviour undefined. In a
// document that is no meta-schema nothing reads $vocabulary.
func requireVocabularies(doc any) {
	schema, _ := doc.(map[string]any)
	vocabs, _ := schema["$vocabulary"].(map[string]any)
	for prefix, names := range map[string][]string{
		"https://json-schema.org/draft/2019-09/vocab/": {"applicator", "validation", "meta-data", "content"},
		"https://json-schema.org/draft/2020-12/vocab/": {"applicator", "unevaluated", "validation", "meta-data", "format-annotation", "format-assertion", "content"},
	} {
		for _, name := range names {
			if vocabs[prefix+"core"] == true && vocabs[prefix+name] == false {
				vocabs[prefix+name] = true
			}
		}
	}
}

// newCompiler returns an evaluator that reads documents through load.
func newCompiler(load loaderFunc) *jsonschema.Compiler {
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft7)
	c.UseLoader(load)
	return c
}

// findFormats notes whether the evaluator can go wrong in doc: it ignores a format
// it does not know, and may read a part that has a $schema of its own under that of
// the whole.
func (v *Validator) findFormats(doc any, whole bool) {
	switch doc := doc.(type) {
	case []any:
		for _, member := range doc {
			v.findFormats(member, false)
		}
	case map[string]any:
		for _, member := range doc {
			v.findFormats(member, false)
		}
		if _, ok := doc["$schema"].(string); ok && !whole {
			v.settle = true
		}
		if name, ok := doc["format"].(string); ok {
			// Not looked up after the first unknown one: a document can hold many
			// that are no formats, such as in an enum.
			v.settle = v.settle || v.knownFormat(name) == nil
		}
	}
}

// knownFormat returns the check the evaluator has for the format name, or nil.
func (v *Validator) knownFormat(name string) *jsonschema.Format {
	if known, ok := v.formats[name]; ok {
		return known
	}
	v.formats[name] = nil
	if schema, err := compileAlone(newCompiler(nil), map[string]any{"format": name}); err == nil {
		v.formats[name] = schema.Format
	}
	return v.formats[name]
}

// compileAlone compiles schema in c, which holds no other.
func compileAlone(c *jsonschema.Compiler, schema map[string]any) (*jsonschema.Schema, error) {
	const url = "urn:alone"
	if err := c.AddResource(url, schema); err != nil {
		return nil, err
	}
	return c.Compile(url)
}

// dialect is what a $schema says about format.
type dialect struct {
	draft       int // 4, 6, 7, 2019 or 2020
	checkFormat bool
}

// dialectKey is a $schema and the draft around it, under which the evaluator reads
// a meta-schema that has no $schema.
type dialectKey struct {
	metaSchema string
	around     int
}

var drafts = map[int]*jsonschema.Draft{4: jsonschema.Draft4, 6: jsonschema.Draft6, 7: jsonschema.Draft7,
	2019: jsonschema.Draft2019, 2020: jsonschema.Draft2020}

// dialect returns what metaSchema, the value of a $schema, says in a schema of the
// draft around.
func (v *Validator) dialect(metaSchema string, around int) (dialect, error) {
	key := dialectKey{metaSchema, around}
	if d, ok := v.dialects[key]; ok {
		return d, nil
	}
	c := newCompiler(v.document)
	c.DefaultDraft(drafts[around])
	schema, err := compileAlone(c, map[string]any{"$schema": metaSchema, "format": "date"})
	if err != nil {
		return dialect{}, fmt.Errorf("$schema %q: %w", errtext.Clip(metaSchema), err)
	}
	d := dialect{schema.DraftVersion, schema.Format != nil}
	v.dialects[key] = d
	return d, nil
}

// settleFormats goes through schema and what it leads to, and has format checked as
// the $schema over each says. The evaluator learns of a part with a $schema of its
// own when it first meets it: where that part is in no place for a schema, what a
// $ref into it leads to follows the $schema of the whole until then, and which of
// two $refs comes first is random.
func (v *Validator) settleFormats(schema *jsonschema.Schema) error {
	if !v.settle {
		return nil
	}
	for todo := []string{schema.Location}; len(todo) > 0; {
		location := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if v.settled[location] {
			continue
		}
		v.settled[location] = true
		s, err := v.compiler.Compile(location) // compiled with schema: returns that one
		if err == nil {
			err = v.settleFormat(s)
		}
		if err == nil {
			todo, err = v.appendNext(todo, reflect.ValueOf(s).Elem())
		}
		if err != nil {
			clear(v.settled) // it fails for the next id too
			clear(v.anchored)
			return err
		}
	}
	return nil
}

// appendNext appends to locations those of the schemas that s, a compiled schema,
// can lead to: what its keywords hold and, by $dynamicRef, the anchors of the schema
// with an id around it. The evaluator exports neither resource nor dynamicAnchors:
// TestValidate_WhatACompiledSchemaHolds fails when an update of it renames them, or
// adds a type that appendLocations does not know.
func (v *Validator) appendNext(locations []string, s reflect.Value) ([]string, error) {
	locations = appendLocations(locations, s)
	resource := s.FieldByName("resource")
	if !resource.IsValid() || !resource.Elem().FieldByName("dynamicAnchors").IsValid() {
		return nil, errors.New("this version of the JSON Schema library is not supported")
	}
	at := resource.Elem().FieldByName("Location").String()
	if v.anchored[at] {
		return locations, nil // once for all schemas in it
	}
	v.anchored[at] = true
	return appendLocations(locations, resource.Elem().FieldByName("dynamicAnchors")), nil
}

// settleFormat sets the check of format in s. A vocabulary that has format checked
// wants for every format JSON Schema defines a check that some values fail
// (Validation 2020-12 and 2019-09 §7.2.2; the godoc of vc.WithCheckSchemaFormat
// says how close each is). Any other name fails under format-assertion, where
// "implementations MUST fail upon encountering unknown formats" (2020-12 §7.2.3);
// 2019-09 §7.2.3 forbids that.
func (v *Validator) settleFormat(s *jsonschema.Schema) error {
	url, pointer, _ := strings.Cut(s.Location, "#")
	doc, ok := v.docs[url]
	if !ok {
		return nil // a published draft
	}
	parts, err := partsTo(doc, pointer)
	if err != nil {
		return err
	}
	schema := parts[len(parts)-1]
	name, ok := schema["format"].(string)
	if !ok {
		return nil
	}
	under, err := v.dialectOver(parts)
	if err != nil {
		return err
	}
	s.Format = nil
	if _, ref := schema["$ref"]; ref && under.draft < 2019 {
		return nil // up to draft-07 what stands beside a $ref is ignored
	}
	byVocabulary := under.checkFormat && under.draft >= 2019
	switch known := v.knownFormat(name); {
	case known != nil:
		if under.checkFormat || v.checkFormat {
			s.Format = known
		}
	case byVocabulary && idnFormats[name] != nil:
		s.Format = idnFormats[name]
	case byVocabulary && under.draft >= 2020:
		// The place first: a long text is cut at its end.
		return fmt.Errorf("format not supported at %q: %q, in %q", "#"+pointer, errtext.Clip(name), url)
	}
	return nil
}

// partsTo returns doc, the parts of it on the way to pointer, as a URL's fragment
// writes it, and last the one at pointer; nil for each that is no object.
func partsTo(doc any, pointer string) ([]map[string]any, error) {
	pointer, err := url.PathUnescape(pointer)
	if err != nil {
		return nil, err
	}
	part, _ := doc.(map[string]any)
	parts := []map[string]any{part}
	for _, token := range strings.Split(pointer, "/")[1:] {
		switch parent := doc.(type) {
		case map[string]any:
			doc = parent[jsonpointer.Unescape(token)]
		case []any:
			i, _ := strconv.Atoi(token) // the evaluator found it
			doc = parent[i]
		}
		part, _ = doc.(map[string]any)
		parts = append(parts, part)
	}
	return parts, nil
}

// dialectOver returns the dialect that the last of parts is under: that of the
// innermost with an id and a $schema, or else that of the first, the document.
func (v *Validator) dialectOver(parts []map[string]any) (dialect, error) {
	metaSchema, ok := parts[0]["$schema"].(string)
	if !ok {
		metaSchema = "http://json-schema.org/draft-07/schema#"
	}
	under, err := v.dialect(metaSchema, 7)
	if err != nil {
		return dialect{}, err
	}
	for _, part := range parts[1:] {
		metaSchema, ok := part["$schema"].(string)
		if !ok || !hasID(part, 4) && !hasID(part, 2020) {
			continue // no id under any draft: its $schema need not even exist
		}
		own, err := v.dialect(metaSchema, under.draft)
		var vocabulary *jsonschema.UnsupportedVocabularyError
		if errors.As(err, &vocabulary) && !hasID(part, 2019) {
			continue // vocabularies came with 2019-09, where id is no id
		}
		if err != nil {
			return dialect{}, err
		}
		if hasID(part, own.draft) {
			under = own
		}
	}
	return under, nil
}

// hasID reports whether schema has an id of its own, without which its $schema
// says nothing.
func hasID(schema map[string]any, draft int) bool {
	name := "$id"
	if draft == 4 {
		name = "id"
	}
	id, _ := schema[name].(string)
	id, _, _ = strings.Cut(id, "#")
	_, ref := schema["$ref"]
	return id != "" && (draft >= 2019 || !ref)
}

var schemaType, dynamicRefType = reflect.TypeFor[*jsonschema.Schema](), reflect.TypeFor[*jsonschema.DynamicRef]()

// appendLocations appends to locations those of the schemas in v, a part of a
// compiled schema. It goes by type, so that no keyword is forgotten, but leaves out
// the field resource, the schema around, which does not apply.
func appendLocations(locations []string, v reflect.Value) []string {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() && v.Type() == schemaType {
			return append(locations, v.Elem().FieldByName("Location").String())
		}
		if !v.IsNil() && v.Type() == dynamicRefType {
			return appendLocations(locations, v.Elem())
		}
	case reflect.Interface:
		return appendLocations(locations, v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).Name != "resource" {
				locations = appendLocations(locations, v.Field(i))
			}
		}
	case reflect.Slice:
		for i := range v.Len() {
			locations = appendLocations(locations, v.Index(i))
		}
	case reflect.Map:
		for members := v.MapRange(); members.Next(); {
			locations = appendLocations(locations, members.Value())
		}
	}
	return locations
}

// decode reads numbers as float64, not as json.Number, which the evaluator
// would expand: 1e99999999 is an error here, whose text repeats the number.
func decode(raw []byte) (doc any, err error) {
	err = json.Unmarshal(raw, &doc)
	return doc, errtext.OneLine(err)
}

func deeperThan(doc any, levels int) bool {
	var members []any
	switch doc := doc.(type) {
	case map[string]any:
		members = slices.Collect(maps.Values(doc))
	case []any:
		members = doc
	default:
		return false
	}
	return levels == 0 || slices.ContainsFunc(members, func(m any) bool { return deeperThan(m, levels-1) })
}

// isEndless reports whether err holds a schema that refers to itself without
// end. The evaluator keeps no trace of one that it counted as a failed branch:
// under not or if, or in anyOf, oneOf or contains when what else matches is
// enough.
func isEndless(err *jsonschema.ValidationError) bool {
	_, ok := err.ErrorKind.(*kind.RefCycle)
	return ok || slices.ContainsFunc(err.Causes, isEndless)
}

// describe lists where the document differs and by which keyword. It never
// shows a value: the document holds personal data, and errors are logged.
func describe(err *jsonschema.ValidationError) string {
	var out []string
	more := false
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		names, isNames := e.ErrorKind.(*kind.PropertyNames)
		if len(e.Causes) > 0 && !isNames {
			for _, cause := range e.Causes {
				if walk(cause); more {
					return
				}
			}
			return
		}
		if len(out) == maxFailures {
			more = true
			return
		}
		if isNames {
			// v6.0.3 gives this kind a location that later members overwrite.
			out = append(out, errtext.Clip(fmt.Sprintf("propertyNames %q", names.Property)))
			return
		}
		out = append(out, errtext.Clip(fmt.Sprintf("%q: %s", pointer(e.InstanceLocation), failure(e.ErrorKind))))
	}
	walk(err)
	text := strings.Join(out, "; ")
	if more {
		text += "; ..."
	}
	return text
}

// failure names the keyword that failed, and the members it speaks of.
func failure(k jsonschema.ErrorKind) string {
	switch k := k.(type) {
	case *kind.FalseSchema:
		return "not allowed"
	case *kind.Not:
		return "not"
	case *kind.Required:
		return "required " + names(k.Missing)
	case *kind.Dependency:
		return "dependencies " + names(k.Missing)
	case *kind.DependentRequired:
		return "dependentRequired " + names(k.Missing)
	case *kind.AdditionalProperties:
		return "additionalProperties " + names(k.Properties)
	}
	if path := k.KeywordPath(); len(path) > 0 {
		return path[0]
	}
	return "invalid"
}

func names(list []string) string {
	quoted := make([]string, len(list))
	for i, name := range list {
		quoted[i] = fmt.Sprintf("%q", name)
	}
	return strings.Join(quoted, ", ")
}

// pointer writes a location as a JSON Pointer (RFC 6901).
func pointer(location []string) string {
	var b strings.Builder
	for _, token := range location {
		b.WriteByte('/')
		b.WriteString(strings.NewReplacer("~", "~0", "/", "~1").Replace(token))
	}
	return b.String()
}
