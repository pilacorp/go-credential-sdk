package ldproc

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/pilacorp/json-gold/ld"
)

// JSONLDLimits is documented at processor.JSONLDLimits, its public name.
type JSONLDLimits struct {
	// MaxValues is the number of JSON values the document may hold: every
	// object member and every array element at any depth, inline @context
	// bodies included. Nothing json-gold merges onto one property can give it
	// more values than the document holds, so this bounds the per-property
	// comparison of Node Map Generation (JSON-LD 1.1 Processing Algorithms and
	// API, W3C REC 2020-07-16, §7.2.2 steps 4.1.2, 6.5.2, 6.6.2.2 and 6.7), which is
	// quadratic in the values of one property. It is checked on the JSON
	// before json-gold runs.
	MaxValues int

	// MaxScopedContextUses is how many times one json-gold operation may
	// apply a term's scoped context or a node's own @context: §5.1.2 steps 8,
	// 9, 11.2 and 13.8.3.2 and §6.1.2 steps 6.1 and 11.1, and @nest as the
	// JSON-LD 1.2 draft's §5.1.2 step 14.2.2 does, which json-gold follows.
	// json-gold runs the Context Processing algorithm on that context each
	// time: at least once per object under a
	// property-scoped term and once per node of a type-scoped type, so the
	// work is about this count times the size of the context. json-gold
	// counts as it goes and stops at the limit. One verification runs a few
	// operations, and each may reach the limit: the proof's canonicalization,
	// the expansion of the conformance check and the compacted-form check. A
	// token (vc+jwt, vc+sd-jwt, vc+cose and their presentations) has no
	// canonicalization and runs the other two, and the JWT and SD-JWT ones
	// first process the @context once more, with the scoped contexts of the
	// document's types, to tell their claims from members of the document.
	// On the legacy canonical forms (LegacyCanonicalize and
	// LegacyCanonicalizeDocument) a set limit also needs every scoped context
	// the document's @context defines to load, used or not.
	MaxScopedContextUses int
}

// ErrTooManyValues is documented at processor.ErrTooManyValues, its public name.
var ErrTooManyValues = errors.New("document exceeds the total values limit")

// ErrTooManyScopedContextUses is documented at processor.ErrTooManyScopedContextUses, its public name.
var ErrTooManyScopedContextUses = errors.New("document exceeds the scoped-context-uses limit")

// CheckJSONLDLimits is documented at processor.CheckJSONLDLimits, its public name.
func CheckJSONLDLimits(doc map[string]interface{}, limits JSONLDLimits) error {
	return checkValues(doc, limits)
}

// checkValues refuses doc when it holds more than limits.MaxValues values. It
// runs on the caller's document before anything converts or copies it, so
// refusing decoded JSON costs at most the limit.
func checkValues(doc interface{}, limits JSONLDLimits) error {
	if limits.MaxValues <= 0 {
		return nil
	}
	c := valueCounter{max: limits.MaxValues}
	if err := c.add(doc); err != nil {
		return err
	}
	if c.n > c.max {
		return fmt.Errorf("%w: limit is %d", ErrTooManyValues, c.max)
	}
	return nil
}

// valueCounter counts every object member and every array element, at any
// depth, and stops once n passes max. A value that is not already JSON data,
// such as a []string or a struct, is counted as json-gold reads it
// (asJSONData). Stopping at max also ends a walk over a document that
// contains itself.
type valueCounter struct {
	n, max int
}

func (c *valueCounter) add(v interface{}) error {
	switch t := v.(type) {
	case nil, string, bool, float64, json.Number:
		return nil
	case map[string]interface{}:
		for _, val := range t {
			if c.n++; c.n > c.max {
				return nil
			}
			if err := c.add(val); err != nil {
				return err
			}
		}
	case []interface{}:
		for _, item := range t {
			if c.n++; c.n > c.max {
				return nil
			}
			if err := c.add(item); err != nil {
				return err
			}
		}
	default:
		data, err := asJSONData(t)
		if err != nil {
			return err
		}
		return c.add(data)
	}
	return nil
}

// apply passes the limits json-gold enforces to opts.
func (l JSONLDLimits) apply(opts *ld.JsonLdOptions) {
	if l.MaxScopedContextUses > 0 {
		opts.MaxScopedContexts = l.MaxScopedContextUses
	}
}

// markScopedContextOverflow makes json-gold's ScopedContextOverflow match
// ErrTooManyScopedContextUses.
func markScopedContextOverflow(err error) error {
	var ldErr *ld.JsonLdError
	if err == nil || errors.Is(err, ErrTooManyScopedContextUses) ||
		!errors.As(err, &ldErr) || ldErr.Code != ld.ScopedContextOverflow {
		return err
	}
	return fmt.Errorf("%w: %w", ErrTooManyScopedContextUses, err)
}
