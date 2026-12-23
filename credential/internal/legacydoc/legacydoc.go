// Package legacydoc is the gate vc.WithLegacyDocuments and
// vp.WithLegacyDocuments put before a document's proof is checked: what the
// option lets Verify read, and the @context checks that must hold first. vc
// and vp call it alike, so the two options cannot drift apart. It is removed
// with those options in a later minor release.
package legacydoc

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
	"github.com/pilacorp/go-credential-sdk/credential/internal/legacyctx"
)

// Gate returns the proof options and the JSON-LD limits a verification of doc
// runs with, and an error that refuses doc before its proof is checked.
//
// Without the option (accepts false) it returns limits unchanged, no option
// and no error: Verify reads only the standard forms.
//
// With it, limits also serve the @context spellings SDK v1.15.1 and earlier
// bundled (processor.JSONLDLimits.LegacyContextSpellings), and doc's @context
// is held to the bundled and approved ones (processor.ValidateContext), at the
// root and at every node below it, the root proof's members, the credentials a
// presentation carries (their proofs included) and @json values included, but
// the root proof's own @context, which the suite replaces with the document's.
// Below the root member verifiableCredential, which holds the credentials a
// presentation carries with their proofs and envelopes, the values in carried
// are approved as well as those in approved. vp passes as carried the values
// given to vc.WithKnownContexts through vp.WithVCValidation while the carried
// credentials are verified, and nil otherwise. A refusal below the root names
// the node that holds the @context by its JSON Pointer, cut to its first 256
// bytes (errtext.Clip). The old forms run a processor that drops what it cannot
// read, and a hex proof (hex true) skips the compacted form check that
// refuses a @context below the root, so this check is the one that keeps an
// unknown context from being fetched or from changing what a term means.
// When it fails, a hex proof is refused with its error; any other proof is
// not checked over the old form (jsonmap.WithLegacyCanonicalForm) and is left
// to the standard checks, as without the option: they refuse a @context in the
// document's own body outside its root proof and @json values
// (ErrNotCompactedForm), check a carried credential only under
// vp.WithVCValidation, which Verify adds unless WithSkipVCValidation is
// passed, and load a context in a member of the root proof or
// anywhere in a carried credential (#240).
func Gate(accepts bool, doc map[string]interface{}, hex bool, approved, carried []interface{}, limits processor.JSONLDLimits) ([]jsonmap.ProofVerifyOpt, processor.JSONLDLimits, error) {
	if !accepts {
		return nil, limits, nil
	}
	limits = limits.LegacyContextSpellings(legacyctx.New())
	err := processor.ValidateContext(doc["@context"], approved, limits)
	if err == nil {
		c := newNestedCheck(approved, limits)
		if len(carried) > 0 {
			c.carried = newNestedCheck(slices.Concat(approved, carried), limits)
		}
		err = c.walk(doc, true)
	}
	if hex && err != nil {
		return nil, limits, err
	}
	return []jsonmap.ProofVerifyOpt{
		jsonmap.WithLossyLegacyHex(hex),
		jsonmap.WithLegacyCanonicalForm(err == nil),
	}, limits, nil
}

// nestedCheck runs processor.ValidateContext on every @context below the root
// of a document. A value that passed once is not checked again: each check
// costs the size of the approved list, and a document can repeat one @context
// in every node.
type nestedCheck struct {
	approved []interface{}
	limits   processor.JSONLDLimits
	passed   map[string]bool // by the value's JSON encoding
	// carried, when set, checks the root member verifiableCredential over its
	// own list, with its own cache: a value it passes has not passed for the
	// presentation's own nodes.
	carried *nestedCheck
}

func newNestedCheck(approved []interface{}, limits processor.JSONLDLimits) *nestedCheck {
	return &nestedCheck{approved: approved, limits: limits, passed: map[string]bool{}}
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

// walk checks every @context in v but the root's own, which Gate checks, and
// that of each root proof. It does not look inside a @context value.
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
			case root && k == "proof":
				err = c.proofs(t[k])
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

// proofs walks the root proof, one object or a list of them, but not each
// one's own @context: the suite replaces it, scoped contexts in it included.
func (c *nestedCheck) proofs(v interface{}) error {
	list, isList := v.([]interface{})
	if !isList {
		list = []interface{}{v}
	}
	for i, p := range list {
		if err := c.proof(p); err != nil {
			if isList {
				return under(err, strconv.Itoa(i))
			}
			return err
		}
	}
	return nil
}

// proof walks one root proof but its own @context.
func (c *nestedCheck) proof(p interface{}) error {
	m, ok := p.(map[string]interface{})
	if !ok {
		return c.walk(p, false)
	}
	for _, k := range sortedKeys(m) {
		if k == "@context" {
			continue
		}
		if err := c.walk(m[k], false); err != nil {
			return under(err, k)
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
	if err := processor.ValidateContext(ctx, c.approved, c.limits); err != nil {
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
