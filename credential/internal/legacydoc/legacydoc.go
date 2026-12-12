// Package legacydoc is the gate vc.WithLegacyDocuments and
// vp.WithLegacyDocuments put before a document's proof is checked: what the
// option lets Verify read, and the @context checks that must hold first. vc
// and vp call it alike, so the two options cannot drift apart. It is removed
// with those options in a later minor release.
package legacydoc

import (
	"encoding/json"
	"sort"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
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
// the root proof's own @context, which the suite replaces with the document's. The
// old forms run a processor that drops what it cannot
// read, and a hex proof (hex true) skips the compacted form check that
// refuses a @context below the root, so this check is the one that keeps an
// unknown context from being fetched or from changing what a term means.
// When it fails, a hex proof is refused with its error; any other proof is
// not checked over the old form (jsonmap.WithLegacyCanonicalForm) and is left
// to the standard checks, as without the option: they refuse a @context in the
// document's own body outside its root proof and @json values
// (ErrNotCompactedForm), check a carried credential only under
// vp.WithVCValidation, and load a context in a member of the root proof or
// anywhere in a carried credential (#240).
func Gate(accepts bool, doc map[string]interface{}, hex bool, approved []interface{}, limits processor.JSONLDLimits) ([]jsonmap.ProofVerifyOpt, processor.JSONLDLimits, error) {
	if !accepts {
		return nil, limits, nil
	}
	limits = limits.LegacyContextSpellings(legacyctx.New())
	err := processor.ValidateContext(doc["@context"], approved, limits)
	if err == nil {
		c := nestedCheck{approved: approved, limits: limits, passed: map[string]bool{}}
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
					err = c.check(t[k])
				}
			case root && k == "proof":
				err = c.proofs(t[k])
			default:
				err = c.walk(t[k], false)
			}
			if err != nil {
				return err
			}
		}
	case []interface{}:
		for _, item := range t {
			if err := c.walk(item, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// proofs walks the root proof, one object or a list of them, but not each
// one's own @context: the suite replaces it, scoped contexts in it included.
func (c *nestedCheck) proofs(v interface{}) error {
	list, ok := v.([]interface{})
	if !ok {
		list = []interface{}{v}
	}
	for _, p := range list {
		m, ok := p.(map[string]interface{})
		if !ok {
			if err := c.walk(p, false); err != nil {
				return err
			}
			continue
		}
		for _, k := range sortedKeys(m) {
			if k == "@context" {
				continue
			}
			if err := c.walk(m[k], false); err != nil {
				return err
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
