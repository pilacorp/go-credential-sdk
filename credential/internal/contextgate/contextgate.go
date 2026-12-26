// Package contextgate is the context validation a verifier runs before it acts
// on a document whose proof is over its RDF (VC Data Integrity 1.0 §4.6). vc
// Verify, vp Verify and the status list client call it before the proof is
// checked, so no DID is resolved for a document that names a context the
// verifier has not approved. It asks the caller's loader for each URL the SDK
// does not bundle, up to the first one the loader does not answer.
package contextgate

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jsonpointer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/proofset"
)

// Check refuses doc when a @context in it is neither bundled nor approved
// (processor.ValidateContext, with processor.ErrUnknownContext). §4.6 names
// the document's own and the one of "any subtree": the nodes below the root,
// the root proofs, @json values, and the credentials a presentation carries,
// their proofs and envelopes included. A root proof's own @context counts too:
// the suite replaces it, but the document keeps the proof, and later calls
// such as Hash load it (§2.4.1: the contexts of the secured document). A
// refusal below the root names the node that holds the @context by its JSON
// Pointer, cut to its first 256 bytes (errtext.Clip).
//
// Below the root member verifiableCredential the values in carried are
// approved as well as those in approved. vp passes as carried the values given
// to vc.WithKnownContexts through vp.WithVCValidation while the carried
// credentials are verified, and nil otherwise. jsonld may count the old
// spellings as bundled (JSONLDOptions.LegacyContextSpellings).
//
// §2.4.1 runs this validation after the proof and lets an implementation order
// the steps another way that protects the same. It does: the check reads only
// the JSON received, which verifying a proof does not change, and Verify still
// needs both to pass.
//
// It returns nil for a document no proof of which signs the RDF: a
// JwtProof2020 covers the body's @context key by key. It does too when there is no proof
// or the proofs cannot be read, which jsonmap.JSONMap.VerifyProof reports
// before it loads anything.
func Check(doc *jsonmap.JSONMap, approved, carried []interface{}, jsonld processor.JSONLDOptions) error {
	if signs, err := proofset.SignsCanonicalForm(doc); err != nil || !signs {
		return nil
	}
	// A copy read back from JSON, so a value built in Go ([]string, typed
	// maps) is walked as the JSON it encodes to.
	body, err := doc.ToMap()
	if err != nil {
		return fmt.Errorf("context validation: %w", err)
	}
	if err := processor.ValidateContext(body["@context"], approved, jsonld); err != nil {
		return err
	}
	c := newNestedCheck(approved, jsonld)
	if len(carried) > 0 {
		c.carried = newNestedCheck(slices.Concat(approved, carried), jsonld)
	}
	return c.walk(body, true)
}

// nestedCheck runs processor.ValidateContext on every @context below the root
// of a document. A value that passed once is not checked again: each check
// costs the size of the approved list, and a document can repeat one @context
// in every node.
type nestedCheck struct {
	approved []interface{}
	jsonld   processor.JSONLDOptions
	passed   map[string]bool // by the value's JSON encoding
	// carried, when set, checks the root member verifiableCredential over its
	// own list, with its own cache: a value it passes has not passed for the
	// presentation's own nodes.
	carried *nestedCheck
}

func newNestedCheck(approved []interface{}, jsonld processor.JSONLDOptions) *nestedCheck {
	return &nestedCheck{approved: approved, jsonld: jsonld, passed: map[string]bool{}}
}

// contextPathError is a refusal of a @context below the root, with the JSON
// Pointer of the node that holds it. The walk appends each token as the error
// unwinds, leaf first, so a refusal deep in a document costs its depth once.
type contextPathError struct {
	tokens []string // leaf first
	err    error
}

func (e *contextPathError) Error() string {
	var b strings.Builder
	for i := len(e.tokens) - 1; i >= 0; i-- {
		b.WriteByte('/')
		b.WriteString(jsonpointer.Escape(e.tokens[i]))
	}
	// The member names are the presenter's: quoted, so none reaches a log raw.
	return fmt.Sprintf("@context at %q: %v", errtext.Clip(b.String()), e.err)
}

func (e *contextPathError) Unwrap() error { return e.err }

// under returns err with token added in front of the path it names.
func under(err error, token string) error {
	if err == nil {
		return nil
	}
	if pe, ok := err.(*contextPathError); ok {
		pe.tokens = append(pe.tokens, token)
		return pe
	}
	return &contextPathError{tokens: []string{token}, err: err}
}

// walk checks every @context in v but the root's own, which Check checks. It
// does not look inside a @context value.
func (c *nestedCheck) walk(v interface{}, root bool) error {
	switch t := v.(type) {
	case map[string]interface{}:
		for _, k := range sortedKeys(t) {
			var err error
			switch {
			case k == "@context":
				if !root {
					if err := c.check(t[k]); err != nil {
						return &contextPathError{err: err}
					}
				}
			case root && k == "verifiableCredential" && c.carried != nil:
				err = c.carried.walk(t[k], false)
			default:
				err = c.walk(t[k], false)
			}
			if err != nil {
				return under(err, k)
			}
		}
	case []interface{}:
		for i, item := range t {
			if err := c.walk(item, false); err != nil {
				return under(err, strconv.Itoa(i))
			}
		}
	}
	return nil
}

func (c *nestedCheck) check(ctx interface{}) error {
	// A value decoded from JSON always encodes; if one did not, it is checked
	// each time rather than cached.
	b, encErr := json.Marshal(ctx)
	key := string(b)
	if encErr == nil && c.passed[key] {
		return nil
	}
	if err := processor.ValidateContext(ctx, c.approved, c.jsonld); err != nil {
		return err
	}
	if encErr == nil {
		c.passed[key] = true
	}
	return nil
}

// sortedKeys returns the keys of m in order, so an error names the same
// @context each time.
func sortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
