package ldproc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/pilacorp/json-gold/ld"
)

// maxContextBytesPerOperation bounds the context bytes one json-gold run
// parses, bundled contexts included: all of those are about 40 KB, and one
// context at maxContextBytes still fits.
const maxContextBytesPerOperation = 4 << 20

// Bounds on the term definitions of one JSON-LD operation. json-gold builds a
// term's IRI by joining it to the IRI of the term it names, so a context that
// fits the byte limits can still hold thousands of IRIs of megabytes each:
// its memory is the number of terms times the longest of these IRIs, and both
// are bounded here for contexts applied once. Bundled contexts count towards
// neither, having been written by hand.
const (
	// maxContextTerms bounds the distinct terms of an operation. schema.org,
	// the largest context in common use, has about 3,000.
	maxContextTerms = 10000
	// maxInlineContextTerms bounds those in the document itself, where real
	// contexts have tens.
	maxInlineContextTerms = 1000
	// maxContextTermBytes bounds a term's name, its IRI as written and @vocab
	// and @base, and also the bytes of all the definitions of terms that other
	// terms expand through. So no IRI of a term, @vocab or @base exceeds three of
	// these while each context is applied once. How contexts are used is for the
	// caller to limit: with JSONLDLimits, with what its loader answers, and with
	// ValidateContext where Verify does not check them. MaxPathBytes counts the
	// @type and @index the document's own @context gives a term. A real IRI is
	// about a tenth of one, and a real context has no chains at all.
	maxContextTermBytes = 1 << 10
)

// contextOverflowError reports a limit as ErrContextOverflow with a text of its
// own: json-gold's on the remote contexts one @context value processes (JSON-LD
// 1.1 Processing Algorithms and API §4.1.2 step 5.2.3), and scopedContexts'. The
// cause comes first on the chain; errors.As with the fork's type finds
// json-gold's error there, whose text names the context.
type contextOverflowError struct{ cause error }

func (e *contextOverflowError) Error() string   { return e.cause.Error() }
func (e *contextOverflowError) Unwrap() []error { return []error{e.cause, ErrContextOverflow} }

func markContextOverflow(err error) error {
	if err == nil || errors.Is(err, ErrContextOverflow) || !hitsRemoteContextLimit(err) {
		return err
	}
	return &contextOverflowError{cause: err}
}

// hitsRemoteContextLimit walks the whole error tree, joined errors included.
// JSON-LD 1.0 mode names the same limit a recursive context inclusion.
func hitsRemoteContextLimit(err error) bool {
	if ldErr, ok := err.(*ld.JsonLdError); ok &&
		(ldErr.Code == ld.ContextOverflow || ldErr.Code == ld.RecursiveContextInclusion) {
		return true
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		return u.Unwrap() != nil && hitsRemoteContextLimit(u.Unwrap())
	case interface{ Unwrap() []error }:
		for _, cause := range u.Unwrap() {
			if hitsRemoteContextLimit(cause) {
				return true
			}
		}
	}
	return false
}

// Refusals of what a document's contexts define, ahead of json-gold.
var (
	ErrTooManyContextTerms = errors.New("too many context term definitions")
	ErrContextTermTooLong  = errors.New("context term is too long")
)

// contextBudget is the loader of one json-gold run. It takes what it serves from
// the bundled contexts and the call's contextSource, and holds the run to the
// bounds above: the source bounds what a sender can make the loader do, the
// budget what json-gold then parses.
type contextBudget struct {
	contexts *contextSource
	// loads counts the contexts served that are not bundled, repeats included:
	// a context that names itself ends here, not in json-gold's recursion.
	// scopedContexts adds each entry it applies.
	loads int
	bytes int
	terms contextTerms
	// doc is what the paths are counted in again (limits) when a context the
	// loader answered gives a keyword another name; names is how many there are.
	doc    interface{}
	limits JSONLDLimits
	names  int
	// legacySpellings serves the spellings of legacyContextURLs from the
	// bundled copies (JSONLDOptions.LegacyContextSpellings).
	legacySpellings bool
}

func newContextBudget(o JSONLDOptions) *contextBudget {
	o = o.Pinned()
	return &contextBudget{
		contexts:        o.contexts,
		terms:           contextTerms{defs: make(map[string][]string), used: make(map[string]bool), given: keywordNames{}},
		doc:             o.input,
		limits:          o.JSONLDLimits,
		legacySpellings: o.legacyContextSpellings,
	}
}

// LoadDocument implements ld.DocumentLoader. Its error is a *contextError.
func (b *contextBudget) LoadDocument(rawURL string) (*ld.RemoteDocument, error) {
	if bundled, ok := legacyContextURLs[rawURL]; ok && b.legacySpellings {
		rawURL = bundled
	}
	data, bundled := wellKnownContexts[rawURL]
	if bundled {
		b.contexts.useBundled(rawURL, data)
	} else {
		if b.loads++; b.loads > maxContextLoads {
			return nil, &contextError{rawURL, ErrContextOverflow}
		}
		var err error
		// json-gold passes no context.Context, so the source's own bound on the
		// loader's time is the only one.
		if data, err = b.contexts.get(context.Background(), rawURL); err != nil {
			return nil, err
		}
	}
	if b.bytes += len(data); b.bytes > maxContextBytesPerOperation {
		return nil, &contextError{rawURL, ErrContextOverflow}
	}
	// json-gold can change a context it is given, so each run decodes its own.
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, &contextError{rawURL, &contextLoadError{err}}
	}
	if !bundled {
		b.terms.addDocument(doc)
		if err := b.terms.check(maxContextTerms); err != nil {
			return nil, &contextError{rawURL, err}
		}
		if err := b.checkPaths(); err != nil {
			return nil, &contextError{rawURL, err}
		}
	}
	return &ld.RemoteDocument{DocumentURL: rawURL, Document: doc}, nil
}

// checkPaths counts the paths of the document again once a loaded context has
// given "@id" or "@nest" a name that checkInput could not know.
func (b *contextBudget) checkPaths() error {
	if b.doc == nil || b.limits.MaxPathBytes <= 0 {
		return nil
	}
	names := len(b.terms.given.of("@id")) + len(b.terms.given.of("@nest"))
	if names == b.names {
		return nil
	}
	b.names = names
	return checkPaths(b.doc, b.limits, b.terms.given)
}

// limitInlineContexts puts doc's own contexts on the operation's budget, before
// json-gold processes them. It must be the budget's, not a count of their own:
// a chain can alternate between the document and remote contexts.
func limitInlineContexts(opts *ld.JsonLdOptions, doc interface{}) error {
	terms := &opts.DocumentLoader.(*contextBudget).terms
	terms.addDocument(doc)
	return terms.check(maxInlineContextTerms)
}

// contextTerms sizes the term definitions of an operation before json-gold
// processes them. Which definition wins depends on the order of the contexts,
// and the document's are read before any remote one, so this ignores order and
// counts every definition of every term another one expands through: an IRI
// can use each of those at most once for every time its context is applied.
type contextTerms struct {
	defs    map[string][]string // a term's IRIs as written
	used    map[string]bool     // the terms other terms expand through
	chain   int                 // the bytes of the definitions of those
	longest int                 // the longest name or IRI as written
	given   keywordNames        // the names terms give to keywords
}

func (c *contextTerms) check(limit int) error {
	if len(c.defs) > limit {
		return fmt.Errorf("%w: limit is %d", ErrTooManyContextTerms, limit)
	}
	if c.longest > maxContextTermBytes || c.chain > maxContextTermBytes {
		return fmt.Errorf("%w: limit is %d bytes", ErrContextTermTooLong, maxContextTermBytes)
	}
	return nil
}

// addDocument adds the @context values anywhere under v.
func (c *contextTerms) addDocument(v interface{}) {
	switch t := v.(type) {
	case []interface{}:
		for _, item := range t {
			c.addDocument(item)
		}
	case map[string]interface{}:
		for key, item := range t {
			if key == "@context" {
				c.add(item)
			} else {
				c.addDocument(item)
			}
		}
	}
}

// add adds a @context value. A string in one is a remote context, which comes
// back through contextBudget when json-gold loads it.
func (c *contextTerms) add(ctx interface{}) {
	switch t := ctx.(type) {
	case []interface{}:
		for _, item := range t {
			c.add(item)
		}
	case map[string]interface{}:
		for key, def := range t {
			switch {
			case key == "@context":
				c.add(def)
			case key == "@vocab", key == "@base":
				if iri, ok := def.(string); ok {
					c.given.add(key, iri)
					c.longest = max(c.longest, len(iri))
					c.link("", iri)
				}
			case !keywordForm.MatchString(key):
				c.define(key, def)
			}
		}
	}
}

func (c *contextTerms) define(term string, def interface{}) {
	iri := term // with no IRI of its own a term is its name, joined to @vocab or a prefix
	switch d := def.(type) {
	case string:
		iri = d
	case map[string]interface{}:
		if id, ok := d["@id"].(string); ok {
			iri = id
		} else if reverse, ok := d["@reverse"].(string); ok {
			iri = reverse
		}
		c.add(d["@context"])
	}
	c.longest = max(c.longest, len(term), len(iri))
	c.defs[term] = append(c.defs[term], iri)
	c.given.add(term, iri)
	if c.used[term] {
		c.link(term, iri)
	}
	if strings.Contains(iri, ":") {
		prefix, _ := expandsThrough(term, iri)
		c.use(prefix)
	}
}

func (c *contextTerms) use(term string) {
	if c.used[term] {
		return
	}
	c.used[term] = true
	for _, iri := range c.defs[term] {
		c.link(term, iri)
	}
}

// link counts the IRI that term, which is part of a chain, is written as. The
// term is "" for @vocab and @base.
func (c *contextTerms) link(term, iri string) {
	prefix, joined := expandsThrough(term, iri)
	if joined {
		c.chain += len(iri)
		c.use(prefix)
	}
	c.use(iri) // a term's name can be any text, one with a colon too
}

// keywordForm is what JSON-LD keeps for keywords (JSON-LD 1.1 Processing
// Algorithms and API §4.2.2 step 5 and §5.2.2 step 2): it ignores a term of
// this form that is no keyword, and expands such an IRI to null. "@1" is a term.
var keywordForm = regexp.MustCompile(`^@[a-zA-Z]+$`)

// expandsThrough reports whether json-gold may join iri, the IRI a context gives
// term, to another: that of the term it returns, which is the part before the
// colon or an alias's whole text, or @vocab or @base. It takes a keyword, a
// blank node and scheme:// as they stand, but not in the name of a term that has
// no IRI of its own, nor where scheme is a path relative to @base.
func expandsThrough(term, iri string) (prefix string, joined bool) {
	prefix, suffix, _ := strings.Cut(iri, ":")
	if term != iri && (keywordForm.MatchString(iri) || prefix == "_" ||
		strings.HasPrefix(suffix, "//") && prefix != "" && !strings.ContainsAny(prefix, "/?#")) {
		return "", false
	}
	return prefix, true
}
