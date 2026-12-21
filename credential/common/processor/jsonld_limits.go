package processor

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/pilacorp/json-gold/ld"

	"github.com/pilacorp/go-credential-sdk/credential/internal/legacyctx"
)

// JSONLDLimits bounds the JSON-LD work a document can cause when it is
// verified. A zero or negative field sets no limit, and the zero value
// changes nothing. The processor functions that take it enforce both fields,
// MaxValues on their input before json-gold runs and MaxScopedContextUses
// through json-gold, except CompactJSONLD, whose expanded input MaxValues
// does not measure, and the Legacy functions, which run piprate/json-gold
// and enforce MaxScopedContextUses through a pre-count with pilacorp/json-gold
// (see that field). piprate/json-gold takes time that grows with the square of
// the values one property holds, so the Legacy functions also refuse more than
// LegacyMaxValues values whatever MaxValues says.
//
// The SDK sets no default: only a consumer knows the largest credential it
// issues, and a limit below that would stop its own credentials verifying. A
// consumer that verifies documents from untrusted callers sets both fields
// from that credential, with headroom.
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

	// legacyContextSpellings serves the @context URLs SDK v1.15.1 and earlier
	// bundled under other spellings (legacyContextURLs) from the bundled
	// copies, and counts them as bundled in ValidateContext. Only
	// LegacyContextSpellings sets it.
	legacyContextSpellings bool
}

// LegacyContextSpellings returns l with the @context spellings SDK v1.15.1
// and earlier bundled, and this SDK does not (credentials/v2.jsonld and
// credentials/examples/v2.jsonld), served offline as the contexts they name
// and counted as bundled by ValidateContext. w3.org does not serve those
// URLs, so without it a document that names one does not verify.
//
// Its argument is a token only this module can make (legacyctx.New); with
// any other, a zero one included, it returns l unchanged. So only
// vc.WithLegacyDocuments and vp.WithLegacyDocuments turn the spellings on.
// It is removed with those options in a later minor release.
func (l JSONLDLimits) LegacyContextSpellings(t legacyctx.Token) JSONLDLimits {
	if t.Valid() {
		l.legacyContextSpellings = true
	}
	return l
}

// ErrTooManyValues is returned when the document holds more values than
// JSONLDLimits.MaxValues.
var ErrTooManyValues = errors.New("document exceeds the total values limit")

// ErrTooManyScopedContextUses is returned when a JSON-LD operation would apply
// scoped contexts more times than JSONLDLimits.MaxScopedContextUses.
var ErrTooManyScopedContextUses = errors.New("document exceeds the scoped-context-uses limit")

// CheckJSONLDLimits refuses doc when it holds more values than
// limits.MaxValues. It counts the values as json-gold reads them and stops
// once the count passes the limit, so a caller can run it on decoded JSON
// before any other work. A value of another Go type, such as a []string or a
// struct, is converted whole before it is counted, and one encoding/json
// cannot read is refused. MaxScopedContextUses needs json-gold and is not
// checked here.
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

// limitsFor returns the optional limits argument of an entry point after
// checking input against MaxValues. More than one limits value is refused
// rather than dropped.
func limitsFor(input interface{}, limits []JSONLDLimits) (JSONLDLimits, error) {
	switch len(limits) {
	case 0:
		return JSONLDLimits{}, nil
	case 1:
		return limits[0], checkValues(input, limits[0])
	}
	return JSONLDLimits{}, fmt.Errorf("processor: pass at most one JSONLDLimits, got %d", len(limits))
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
