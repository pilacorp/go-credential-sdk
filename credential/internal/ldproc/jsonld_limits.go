package ldproc

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"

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

	// MaxPathBytes is how long the paths of all values may be together: the
	// path of a value is the names of the members it is in and the ids of the
	// objects around it, where an id under @nest belongs to the object that
	// holds @nest. An id is a member named "id", "@id" or by a term a context
	// makes another name for one, and @nest has such names too (keywordNames);
	// those of a context a loader answers count once json-gold loads it
	// (contextBudget.checkPaths). All of these are on the path, whatever
	// container, @nest, @graph or @list stands between. A member's name counts
	// with the @type, @language and @index a @context in the document gives the
	// term of that name, the longest where several do, and with those of the
	// property that @index names. Nothing else a context adds is counted
	// (contextTerms limits part of it). It is checked where MaxValues is, and
	// again for the names of a loaded context.
	MaxPathBytes int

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

// ErrPathsTooLong is documented at processor.ErrPathsTooLong, its public name.
var ErrPathsTooLong = errors.New("document exceeds the limit on the total length of its paths")

// ErrTooManyScopedContextUses is documented at processor.ErrTooManyScopedContextUses, its public name.
var ErrTooManyScopedContextUses = errors.New("document exceeds the scoped-context-uses limit")

// CheckJSONLDLimits is documented at processor.CheckJSONLDLimits, its public name.
func CheckJSONLDLimits(doc map[string]interface{}, limits JSONLDLimits) error {
	return checkInput(doc, limits)
}

// checkInput holds doc to the limits that need no json-gold.
func checkInput(doc interface{}, limits JSONLDLimits) error {
	if err := checkValues(doc, limits); err != nil {
		return err
	}
	return checkPaths(doc, limits, nil)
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

// checkPaths refuses doc when the paths of its values are longer together than
// limits.MaxPathBytes. Like checkValues it reads the caller's document as it
// is and stops at the limit. loaded holds the names given to keywords by the
// contexts read so far, nil before any is.
func checkPaths(doc interface{}, limits JSONLDLimits, loaded keywordNames) error {
	if limits.MaxPathBytes <= 0 {
		return nil
	}
	c := pathCounter{max: limits.MaxPathBytes, given: keywordNames{},
		pathNames: pathNames{ids: loaded.of("@id"), nests: loaded.of("@nest")}}
	if err := c.add(doc, 1, false); err != nil {
		return err
	}
	if c.n <= c.max && (len(c.found) > 0 || len(c.given) > 0) {
		if loaded == nil {
			loaded = c.given
		}
		// Again, now that every @context of the document has been read. Expansion
		// makes each key of an index map a value of the property @index names.
		terms := maps.Clone(c.found)
		for name, properties := range c.indexed {
			longest := 0
			for _, property := range properties {
				longest = max(longest, c.found[property])
			}
			terms[name] += longest
		}
		c = pathCounter{max: c.max, given: keywordNames{},
			pathNames: pathNames{terms: terms, ids: loaded.of("@id"), nests: loaded.of("@nest")}}
		if err := c.add(doc, 1, false); err != nil {
			return err
		}
	}
	if c.n > c.max {
		return fmt.Errorf("%w: limit is %d bytes", ErrPathsTooLong, c.max)
	}
	return nil
}

// keywordNames holds, by what contexts write as the IRI of a term, the terms
// that are given it. A term can name a keyword through other terms.
type keywordNames map[string][]string

// add records the IRI a context gives term. JSON-LD joins @vocab to a name that is
// no term, the empty name included. "@" can be joined to a later @vocab first, so
// then every end of a keyword counts as a name for it.
func (k keywordNames) add(term, iri string) {
	if term == "@vocab" {
		term = ""
		if iri == "@" {
			for _, keyword := range []string{"@id", "@nest"} {
				for i := 1; i <= len(keyword); i++ {
					k[keyword] = append(k[keyword], keyword[i:])
				}
			}
		}
	}
	if keywordForm.MatchString(term) {
		return
	}
	k[iri] = append(k[iri], term)
	if term == "@" { // it can be a prefix for itself
		k["@id"] = append(k["@id"], "@:id")
		k["@nest"] = append(k["@nest"], "@:nest")
	}
	if prefix, ok := strings.CutSuffix(term, ":"); ok { // a compact IRI with nothing behind the prefix
		k[prefix] = append(k[prefix], term)
	}
}

// of returns every name keyword may have in a document: itself, for "@id" the
// "id" of the bundled contexts, and the terms of k that lead to one of these.
// Which definition holds where a member stands is not looked at.
func (k keywordNames) of(keyword string) map[string]bool {
	names := map[string]bool{keyword: true}
	next := []string{keyword}
	if keyword == "@id" {
		names["id"] = true
		next = append(next, "id")
	}
	for len(next) > 0 {
		name := next[len(next)-1]
		next = next[:len(next)-1]
		for _, term := range k[name] {
			if !names[term] {
				names[term] = true
				next = append(next, term)
			}
		}
	}
	return names
}

// pathNames is what the names of members mean to pathCounter.
type pathNames struct {
	terms      map[string]int // what a member's name counts beside its own length, see define
	ids, nests map[string]bool
}

// pathCounter adds up the lengths of the paths of all values, and stops once n
// passes max. No path counts as empty, so max also ends a walk over a document
// that contains itself.
type pathCounter struct {
	n, max int
	nested int // the objects under @nest that idsOf has read

	pathNames
	found map[string]int // the lengths define has read from the contexts met so far
	given keywordNames   // and the names those give to keywords

	indexed map[string][]string // by term, the properties its @index names
}

// add counts the values in v, which stands at a path of the given length.
// nested says that v is under @nest: the ids there are on the path already.
func (c *pathCounter) add(v interface{}, path int, nested bool) error {
	v, err := topLevelJSON(v)
	if err != nil {
		return err
	}
	switch t := v.(type) {
	case map[string]interface{}:
		if !nested {
			path += c.idsOf(t)
		}
		for name, val := range t {
			at := path + len(name) + c.terms[name]
			if c.n += at; c.n > c.max {
				return nil
			}
			names := c.pathNames
			if name == "@context" {
				c.define(val)
				c.pathNames = pathNames{} // the names in it are not members of a node
			}
			err := c.add(val, at, c.nests[name])
			c.pathNames = names
			if err != nil {
				return err
			}
		}
	case []interface{}:
		for _, item := range t {
			if c.n += path; c.n > c.max {
				return nil
			}
			if err := c.add(item, path, nested); err != nil {
				return err
			}
		}
	}
	return nil
}

// define records, for each term ctx defines, the IRI ctx writes for it and how
// long its @type, @language and @index are together, the longest where a term is
// defined more than once: which definition holds for a member depends on where
// it stands. The scoped contexts in ctx are members named @context of their own,
// which add reads.
func (c *pathCounter) define(ctx interface{}) {
	ctx, _ = topLevelJSON(ctx)
	for _, entry := range ld.Arrayify(ctx) {
		entry, _ = topLevelJSON(entry)
		terms, _ := entry.(map[string]interface{})
		for name, v := range terms {
			v, _ = topLevelJSON(v)
			iri, _ := v.(string)
			definition, _ := v.(map[string]interface{})
			n := 0
			for _, keyword := range []string{"@id", "@type", "@language", "@index"} {
				v, _ := topLevelJSON(definition[keyword])
				text, _ := v.(string)
				if keyword == "@id" {
					iri += text
					continue
				}
				n += len(text)
				if keyword == "@index" && text != "" {
					if c.indexed == nil {
						c.indexed = map[string][]string{}
					}
					c.indexed[name] = append(c.indexed[name], text)
				}
			}
			c.given.add(name, iri)
			if n > c.found[name] {
				if c.found == nil {
					c.found = map[string]int{}
				}
				c.found[name] = n
			}
		}
	}
}

// idsOf adds up the lengths of the ids t gives its node: its own, and those
// under @nest, whose members expansion reads as t's own (JSON-LD 1.1 Processing
// Algorithms and API §5.1.2 step 14). Each object under @nest is a value of the
// document, so past max of them the document is refused whatever idsOf returns.
// A value encoding/json cannot read is passed over: add reports it.
func (c *pathCounter) idsOf(t map[string]interface{}) int {
	n := 0
	for name, v := range t {
		if c.ids[name] {
			v, _ := topLevelJSON(v)
			id, _ := v.(string)
			n += len(id)
		}
		if !c.nests[name] {
			continue
		}
		nest, _ := topLevelJSON(v)
		for _, item := range ld.Arrayify(nest) {
			item, _ = topLevelJSON(item)
			object, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			if c.nested++; c.nested > c.max {
				return n
			}
			n += c.idsOf(object)
		}
	}
	return n
}

// topLevelJSON returns v as json-gold reads it (asJSONData), without walking a
// v that is JSON data at the top: its members may still be of other types.
func topLevelJSON(v interface{}) (interface{}, error) {
	switch v.(type) {
	case nil, string, bool, float64, json.Number, map[string]interface{}, []interface{}:
		return v, nil
	}
	return asJSONData(v)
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
