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
	// location of each mismatch, so 400 KB that nest 3,000 deep took gigabytes
	// against a trusted schema that recurses.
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
	compiler *jsonschema.Compiler
	load     Load
	doc      any
	approved map[string]bool             // what the caller's function answered for
	docs     map[string]any              // by URL, what the evaluator took from that function
	passed   map[*jsonschema.Schema]bool // what doc conforms to
}

// New returns a Validator for doc. A schema that has no $schema is read as
// draft-07.
func New(doc map[string]interface{}, load Load) (*Validator, error) {
	// A document that was built, not parsed, holds Go types the evaluator does
	// not know.
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal the document: %w", err)
	}
	v := &Validator{load: load, approved: map[string]bool{}, docs: map[string]any{}, passed: map[*jsonschema.Schema]bool{}}
	if v.doc, err = decode(raw); err != nil {
		return nil, fmt.Errorf("failed to unmarshal the document: %w", err)
	}
	if deeperThan(v.doc, maxDepth) {
		return nil, fmt.Errorf("the document nests deeper than %d levels", maxDepth)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft7)
	c.AssertFormat()
	// Asked for what a schema names in $ref and $schema, but not for the drafts
	// published at json-schema.org, which are part of the evaluator.
	c.UseLoader(loaderFunc(func(url string) (any, error) {
		v.approved[url] = true
		doc, err := v.read(url)
		if err == nil {
			v.docs[url] = doc
		}
		return doc, err
	}))
	v.compiler = c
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
	return doc, nil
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
