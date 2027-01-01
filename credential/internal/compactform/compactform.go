// Package compactform checks that the JSON of a verified JSON-LD credential or
// presentation says what its signed meaning says, to a reader that takes each
// member by name. It enforces VC Data Model 2.0 §7.1 step 2 (a verifier
// refuses a document that is not compacted JSON-LD), using the recompaction
// of VC Data Integrity 1.0 §4.6 against the bundled contexts the document
// names.
//
// A proof over the canonical RDF accepts any JSON with the same RDF, so a
// holder can rename a member with an alias or a context inside the document,
// write it as a full IRI, move it under @nest or map an added one to @none,
// and a reader that looks the member up by name would miss it, read another
// signed value under its name, or read a value nobody signed. The check
// compacts the document against the known context (the bundled contexts it
// names) and against its own @context, and, for the whole document but the
// credentials a presentation carries (Rules.Counts, each checked on its own):
//
//   - every member must be written as the own form writes it, the case of a
//     language tag aside;
//   - every member the known form names by a term must hold, under that name,
//     the known value, at any depth. A name in several languages is written
//     as VC Data Model 2.0 §11.1 writes it: language value objects, each with
//     its @language, under the one term, not a term of the issuer's own per
//     language;
//   - a single-value property (Rules.Single, Rules.OwnSingle) must not be an
//     array, and the nodes and counts the SDK reads (Rules.Nodes,
//     Rules.Counts) must be under their names, not under their VC Data Model
//     IRI.
//
// Anywhere in the document, the known form must hold no @index, @included or
// @reverse and, for a credential, must name every VC Data Model term it holds:
// any of these means a reader would read an unsigned member or miss a signed
// one. Before either form is made, the document must hold no node with a
// relative id or type and no property named by a blank node, which RDF
// conversion drops (ldproc.CompactedForms).
//
// RDF has no tree: what is said of a node can be written in any node object
// with its id, at the same proof. So no node object below the root may hold,
// under the root's id, a member the SDK reads at the root, and what
// Rules.Defaulted names must stand by name where the SDK looks for it (see
// restated and passedOver).
//
// A member a bundled context does not define comes out of the known form as a
// full or compact IRI and is checked only against the own form (with
// undefined-terms/v2 last, only a member written as a full or compact IRI, or
// mapped outside its vocabulary by a context that is not bundled, does): the
// own form comes from the document's context and binds nothing more. Verify
// validates that context first (VC Data Integrity 1.0 §4.6,
// contextgate.Check): it is bundled or the verifier approved it.
//
// What remains: RDF conversion also drops the @direction of a text, which VC
// Data Model 2.0 §11.1 lets an issuer write, so one can be added, changed or
// removed. And a claim of a node the issuer names in two places, such as an
// issuer that is its own subject, can be moved from one to the other, and the
// values of one subject can be split over two objects with its id. Refusing
// either would refuse documents issuers write.
//
// All this is for a proof over the RDF. CheckSigned is for a signature over the
// JSON itself, which leaves a holder nothing to rewrite: it holds the signer
// to the members in Rules only.
package compactform

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
)

// Rules names the properties a document type is checked on.
type Rules struct {
	Single []string // single values compared with the known form
	// OwnSingle are single values compared with the known form where a bundled
	// context defines them and with the own form otherwise: the validity dates
	// of a presentation, an SDK extension no bundled context defines. Each
	// entry lists names the SDK reads alike, such as validUntil and
	// expirationDate: a value under the VC Data Model IRI of one must be there
	// under one of them. The own form binds nothing, so an alias can hide a
	// date with any other IRI (undefined-terms/v2 gives it one); a
	// presentation's freshness rests on its challenge and domain.
	OwnSingle [][]string
	Nodes     []string // nodes that must be objects or ids under their names
	// Read are the Nodes whose members the SDK reads, beyond the id. Check
	// compares the whole document; CheckSigned only these.
	Read []string
	// Defaulted are, by Read property or "" for the document, the members the
	// SDK takes a default for when the node does not hold them by name. Such a
	// member is known by the last part of its IRI, after "#", "/" or ":". It is
	// refused in the node when the name is absent there, and in another object
	// with the id of the node, so that a statement is not passed over for the
	// default. Check only.
	Defaulted map[string][]string
	Counts    []string // compared by number of values only (embedded credentials)
	// Members are the other root members the data model defines. One the known
	// form holds must be there by that name, with as many values (CheckSigned;
	// Check compares every member).
	Members []string
	// NamedVCDMTerms refuses a VC Data Model term the known form can only
	// write as a full IRI. A credential needs it: the issuer signed it and the
	// holder must not relabel its context. A presentation is signed by its
	// holder, who may map an extension term to a VCDM IRI (vp godoc).
	NamedVCDMTerms bool
}

// Check compares body (a document without its proof) with its compacted forms
// under rules. The error wraps processor.ErrNotCompactedForm and names the
// property path.
//
// jsonld bounds the JSON-LD work of the compactions (processor.JSONLDOptions).
func Check(body map[string]interface{}, rules Rules, jsonld processor.JSONLDOptions) error {
	own, known, err := ldproc.CompactedForms(body, jsonld)
	if err != nil {
		return err
	}

	// Compaction drops null array elements, except inside a JSON literal; a
	// reader still sees one where it shifts the signed values. (Compaction
	// spreads an array literal's elements as values at every depth, so a
	// literal it changes, such as [null], [[1, 2], 3] or [[], 1], is refused:
	// closed, not open.)
	if path, found := nullElement(body, own, document); found {
		return notCompacted(path.String())
	}
	for _, k := range rules.Single {
		if !sameValue(single(body[k]), single(known[k]), true) {
			return notCompacted(k)
		}
	}
	for _, k := range slices.Concat(rules.OwnSingle...) {
		want, defined := known[k]
		if !defined {
			want = own[k]
		}
		if !sameValue(single(body[k]), single(want), true) {
			return notCompacted(k)
		}
	}
	if !sameTypes(body["type"], known["type"]) {
		return notCompacted("type")
	}
	if k, ok := sameByName(body, known, rules); !ok {
		return notCompacted(k)
	}
	// Every member, not only those the SDK reads: an application reads the
	// others by name too. Embedded credentials are left to their own checks.
	if k, ok := ownForm(withoutCounts(body, rules), withoutCounts(own, rules)); !ok {
		return notCompacted(k)
	}
	top := withoutCounts(known, rules)
	if path, ok := boundMembers(body, top, document); !ok {
		return notCompacted(path.String())
	}
	if path, ok := unnamed(top, document, true, rules.NamedVCDMTerms); !ok {
		return notCompacted(path.String())
	}
	if path, ok := restated(top, rules); ok {
		return notCompacted(path)
	}
	for _, k := range slices.Sorted(maps.Keys(rules.Defaulted)) {
		if path, ok := passedOver(body, top, k, rules.Defaulted[k]); ok {
			return notCompacted(path)
		}
	}
	return nil
}

// notCompacted is the refusal for the property at path. Keys come from the
// document: quoted, so a control character in one cannot forge a log line.
func notCompacted(path string) error {
	return fmt.Errorf("%w: %q", processor.ErrNotCompactedForm, errtext.Clip(path))
}

// sameByName returns the first property of rules the known form holds and the
// body does not hold by that name with as many values. Check and CheckSigned
// share it, so what one refuses here the other does too.
func sameByName(body, known map[string]interface{}, rules Rules) (string, bool) {
	for _, names := range rules.OwnSingle {
		for _, k := range names {
			iri := underIRI(known, k)
			if !noValue(iri) && !slices.ContainsFunc(names, func(n string) bool { return sameValue(single(body[n]), valueOf(iri), true) }) {
				return k, false
			}
		}
	}
	for _, k := range rules.Nodes {
		if !sameNodes(body[k], known[k]) {
			return k, false
		}
	}
	for _, k := range rules.Counts {
		if len(values(body[k])) != len(values(known[k])) {
			return k, false
		}
	}
	// A value the term does not fit (a string for holder, a credential that is
	// no graph) leaves the property under its IRI.
	for _, k := range slices.Concat(rules.Nodes, rules.Counts) {
		if !noValue(underIRI(known, k)) {
			return k, false
		}
	}
	// A member the known form lacks is not compared: a context that is not
	// bundled gives it a meaning of its own.
	for _, k := range rules.Members {
		n := len(values(known[k])) + len(values(underIRI(known, k)))
		if n > 0 && len(values(body[k])) != n {
			return k, false
		}
	}
	return "", true
}

// restated returns the path of a node object that says of the document, or of a
// node in rules.Read, what the SDK looks for elsewhere: one below the root that
// has the root's id and holds a member in rules, or a second value of a Read
// property with the id of the first.
//
// The RDF is the same wherever a statement stands, so a holder could move
// validUntil from the root to a reference the issuer made to the document, or
// swap the positions of two status entries that share an id. An id may be a
// blank node label the holder added.
func restated(known map[string]interface{}, rules Rules) (string, bool) {
	for _, k := range rules.Read {
		seen := map[string]bool{}
		for i, v := range values(known[k]) {
			id, isString := single(v).(string)
			if !isString {
				continue // no id: nothing else can name the node
			}
			if seen[id] {
				return fmt.Sprintf("%s[%d]", k, i), true
			}
			seen[id] = true
		}
	}
	root, isString := known["id"].(string)
	if !isString {
		return "", false
	}
	read := map[string]bool{}
	for _, k := range slices.Concat(rules.Single, slices.Concat(rules.OwnSingle...), rules.Nodes, rules.Counts, rules.Members) {
		read[k] = true
	}
	for _, k := range sortedKeys(known) {
		if path, ok := findStatement(known[k], document.member(k), func(id interface{}, member string) bool {
			return id == root && (read[member] || namesVCDMTerm(member))
		}); ok {
			return path.String(), true
		}
	}
	return "", false
}

// LocalName returns the last part of a member's IRI, after "#", "/" or ":", or the
// member itself when it is a plain name.
func LocalName(member string) string {
	return member[strings.LastIndexAny(member, "#/:")+1:]
}

// passedOver returns the path of a member in names (Rules.Defaulted) that the
// document states of a value of property, or of itself when property is "", and
// that a reader of that node does not find by its name: in another node object with
// its id, the root included, or in the node under an IRI.
func passedOver(body, known map[string]interface{}, property string, names []string) (string, bool) {
	named := func(member string) string { // the name in names member stands for, if any
		if local := LocalName(member); slices.Contains(names, local) {
			return local
		}
		return ""
	}
	ids := map[string]bool{}
	var others []interface{} // the values of property without the members a reader finds
	written, nodes := values(body[property]), values(known[property])
	path := func(i int, member string) string { return fmt.Sprintf("%s[%d].%s", property, i, member) }
	if property == "" {
		written, nodes = []interface{}{body}, []interface{}{known}
		path = func(_ int, member string) string { return member }
	}
	if len(nodes) == 0 {
		return "", false // no node, no default
	}
	for i, v := range nodes {
		if id, isString := single(v).(string); isString {
			ids[id] = true
		}
		if node, isObject := v.(map[string]interface{}); isObject {
			var own map[string]interface{} // boundMembers has paired the two lists
			if i < len(written) {
				own, _ = written[i].(map[string]interface{})
			}
			node = maps.Clone(node)
			for _, member := range sortedKeys(node) {
				name := named(member)
				if name == "" || noValue(node[member]) {
					continue
				}
				if noValue(own[name]) {
					return path(i, member), true
				}
				delete(node, member)
			}
			v = node
		}
		others = append(others, v)
	}
	rest := others[0]
	if property != "" {
		root := maps.Clone(known)
		root[property] = others
		rest = root
	}
	stated, ok := findStatement(rest, document, func(id interface{}, member string) bool {
		s, isString := id.(string)
		return isString && ids[s] && named(member) != ""
	})
	return stated.String(), ok
}

// findStatement walks v and returns the path of the first member of a node object
// that states, given the id of the object and the name of the member, accepts.
func findStatement(v interface{}, path *place, states func(id interface{}, member string) bool) (*place, bool) {
	switch t := v.(type) {
	case map[string]interface{}:
		if isJSONLiteral(t) {
			return nil, false // data, not nodes
		}
		for _, k := range sortedKeys(t) {
			sub := path.member(k)
			if states(t["id"], k) && !noValue(t[k]) {
				return sub, true
			}
			if p, ok := findStatement(t[k], sub, states); ok {
				return p, true
			}
		}
	case []interface{}:
		for i, e := range t {
			if p, ok := findStatement(e, path.element(i), states); ok {
				return p, true
			}
		}
	}
	return nil, false
}

// ownForm returns the first member of body that is not as its own context
// compacts it: under @nest, mapped to @none, renamed by a context of its own
// at any depth, or written in any other form JSON-LD reads alike.
func ownForm(body, own map[string]interface{}) (string, bool) {
	keys := make(map[string]interface{}, len(body)+len(own))
	for k := range body {
		keys[k] = nil
	}
	for k := range own {
		keys[k] = nil
	}
	for _, k := range sortedKeys(keys) {
		if !sameOwnForm(body[k], own[k]) {
			return k, false
		}
	}
	return "", true
}

// withoutCounts returns a form of the document without rules.Counts:
// embedded credentials are graphs the presentation's context compacts, and
// each is checked against its own contexts when it is verified.
func withoutCounts(form map[string]interface{}, rules Rules) map[string]interface{} {
	top := make(map[string]interface{}, len(form))
	for k, v := range form {
		top[k] = v
	}
	for _, k := range rules.Counts {
		delete(top, k) // under its IRI, sameByName has refused it
	}
	return top
}

// vcdmVocabularies are the vocabularies of the VC Data Model terms the SDK
// reads (credentials v1 and v2 share the first). A term of theirs comes out of
// the known form as a full IRI only when the document's bundled contexts do not
// define it: a VCDM 2.0 credential relabelled with the v1 context, where the
// status# terms (BitstringStatusListEntry) and 2.0 additions such as
// renderMethod are not terms. The SDK reads those by name, so it would miss
// them. This is SDK policy (VC Data Integrity 1.0 §4.6 allows further errors),
// not a rule of either data model.
var vcdmVocabularies = []string{
	"https://www.w3.org/2018/credentials#",
	"https://www.w3.org/ns/credentials/status#",
}

// rdfKeywords are the keywords with which a holder changes the JSON and not the
// RDF, so that the proof holds. No bundled context aliases or uses them.
//
//   - @index yields no triple: the raw member that compacts to it is an unsigned
//     value under a name of the holder's choosing.
//   - @included yields none for being there: it restates any node, so a member
//     can be taken from where it is read and put in it.
//   - @reverse does that to the node a statement starts from, when it repeats
//     the statement on the node it leads to.
var rdfKeywords = []string{"@index", "@included", "@reverse"}

// unnamed walks the known form and returns the path of a member the SDK cannot
// read by name: when rdf is set, a keyword of rdfKeywords, and when vcdm is set,
// a VCDM term as a full IRI (key or type). It does not look into a JSON literal,
// whose keys are data.
func unnamed(v interface{}, path *place, rdf, vcdm bool) (*place, bool) {
	switch t := v.(type) {
	case map[string]interface{}:
		if isJSONLiteral(t) {
			return path, true
		}
		for _, key := range sortedKeys(t) {
			e := t[key]
			if noValue(e) {
				continue // no triple: nothing to misread
			}
			sub := path.member(key)
			if (rdf && slices.Contains(rdfKeywords, key)) || (vcdm && namesVCDMTerm(key)) {
				return sub, false
			}
			if vcdm && key == "type" {
				for _, ty := range values(e) {
					if s, ok := ty.(string); ok && namesVCDMTerm(s) {
						return sub, false
					}
				}
			}
			if p, ok := unnamed(e, sub, rdf, vcdm); !ok {
				return p, false
			}
		}
	case []interface{}:
		for i, e := range t {
			if p, ok := unnamed(e, path.element(i), rdf, vcdm); !ok {
				return p, false
			}
		}
	}
	return path, true
}

// vcdmNames are the names the known form gives a term of the first vocabulary
// its contexts do not define where it stands, or whose value the term does not
// fit: its IRI, and that IRI under the prefix cred, which the v1 context
// defines for a presentation.
func vcdmNames(k string) [2]string { return [2]string{vcdmVocabularies[0] + k, "cred:" + k} }

// underIRI returns what the known form holds for k under one of vcdmNames.
func underIRI(known map[string]interface{}, k string) interface{} {
	for _, name := range vcdmNames(k) {
		if v := known[name]; !noValue(v) {
			return v
		}
	}
	return nil
}

// namesVCDMTerm is IsVCDMIRI for a name in the known form. The v1 context
// defines the prefix cred for the first vocabulary, so such an IRI can also
// come out as a compact IRI there.
func namesVCDMTerm(s string) bool {
	return strings.HasPrefix(s, "cred:") || IsVCDMIRI(s)
}

// IsVCDMIRI reports whether s is the full IRI of a term in a vocabulary of the
// VC Data Model.
func IsVCDMIRI(s string) bool {
	for _, ns := range vcdmVocabularies {
		if strings.HasPrefix(s, ns) {
			return true
		}
	}
	return false
}

// bound reports whether raw holds, under every term the known form uses, the
// known value, and returns the path where it does not. Full and compact IRI
// keys are skipped: no bundled term defines them. type is compared with
// sameTypes, since a type a bundled context does not define is an IRI there.
//
// The own context may give a term a datatype, a language or a container that
// the known term lacks, so the same signed value is written differently in the
// two forms: a value object, {"@list": ...}, a list of language values, a map
// keyed by id. Those are compared by the values they hold, not by shape.
func bound(raw, known interface{}, path *place) (*place, bool) {
	known = unwrap(known)
	if k, ok := known.(map[string]interface{}); ok && k["@value"] != nil && isJSONLiteral(k) {
		// A JSON literal is compared before raw is unwrapped: a one-element
		// array is its own value there. Compaction returns the literal and
		// "add value" spreads an array (JSON-LD 1.1 API §1.4.1, §6.1.2 steps 7
		// and 12.8.10; json-ld-api#560), so [x] comes out as x. Matching the
		// two would let a holder swap a signed [x] with a signed x, so such
		// literals are refused.
		return path, reflect.DeepEqual(valueOf(raw), k["@value"])
	}
	raw = unwrap(raw)
	if r, ok := raw.(map[string]interface{}); ok && r["@value"] == nil {
		if p, ok, handled := boundContainer(r, known, path); handled {
			return p, ok
		}
	}
	if k, ok := known.(map[string]interface{}); ok {
		if v, isValue := k["@value"]; isValue {
			if isJSONLiteral(k) {
				// A JSON literal is signed as the exact JSON: no shape is lost.
				return path, reflect.DeepEqual(valueOf(raw), v)
			}
			return path, sameValue(valueOf(raw), v, false)
		}
		for _, kw := range []string{"@list", "@set"} {
			if l, isList := k[kw]; isList && len(k) == 1 {
				if r, ok := raw.(map[string]interface{}); ok && len(r) == 1 && r[kw] != nil {
					raw = r[kw]
				}
				return bound(raw, l, path)
			}
		}
	}
	switch k := known.(type) {
	case map[string]interface{}:
		r, ok := raw.(map[string]interface{})
		if !ok {
			// A node reference compacts to its id, or, for a term typed
			// @vocab, to the id relative to the examples vocabulary.
			if id, isID := k["id"]; isID && len(k) == 1 {
				if s, isString := raw.(string); isString && id == examplesVocab+s {
					return path, true
				}
				return path, sameValue(raw, id, false)
			}
			return path, false
		}
		return boundMembers(r, k, path)
	case []interface{}:
		r := values(raw)
		if len(r) != len(k) {
			return path, false
		}
		for i := range k {
			if p, ok := bound(r[i], k[i], path.element(i)); !ok {
				return p, false
			}
		}
		return path, true
	case nil:
		return path, normalize(raw) == nil
	default:
		return path, sameValue(valueOf(raw), known, false)
	}
}

// boundMembers is bound for the members of a node object the known form names
// by a term. path is the node's path, document for the root.
func boundMembers(raw, known map[string]interface{}, path *place) (*place, bool) {
	for _, key := range sortedKeys(known) {
		kv := known[key]
		if isIRI(key) || strings.HasPrefix(key, "@") {
			continue // the holder's own terms bind nothing
		}
		sub := path.member(key)
		if key == "type" {
			if !sameTypes(raw[key], kv) {
				return sub, false
			}
			continue
		}
		if p, ok := bound(raw[key], kv, sub); !ok {
			return p, false
		}
	}
	return path, true
}

// boundContainer compares a raw map that the own context reads as a language
// map or an id map with the known values it stands for, and passes any other
// map to boundTypeMap. handled is false when raw is not such a map.
func boundContainer(raw map[string]interface{}, known interface{}, path *place) (*place, bool, bool) {
	items := append([]interface{}(nil), values(known)...)
	if len(items) == 0 {
		return path, false, false
	}
	_, hasNone := raw["@none"]
	langs, ids := true, true
	for i, it := range items {
		if s, isString := it.(string); isString && hasNone {
			// An untagged string under @none compacts to the plain string.
			it = map[string]interface{}{"@value": s}
			items[i] = it
		}
		m, ok := it.(map[string]interface{})
		if !ok {
			return path, false, false
		}
		_, isValue := m["@value"]
		if _, tagged := m["@language"]; !isValue || (!tagged && !hasNone) {
			langs = false
		}
		if id, ok := m["id"].(string); !ok || raw[id] == nil {
			ids = false
		}
	}
	// A node holds its own id; an id map is keyed by the ids it holds.
	if _, isNode := raw["id"]; isNode {
		ids = false
	}
	switch {
	case langs:
		var got []interface{}
		for _, lang := range sortedKeys(raw) {
			for _, v := range values(raw[lang]) {
				item := map[string]interface{}{"@value": v}
				if lang != "@none" {
					item["@language"] = lang
				}
				got = append(got, item)
			}
		}
		return path, sameLanguageValues(got, items), true
	case ids:
		if len(raw) != len(items) {
			return path, false, true
		}
		for _, it := range items {
			node := it.(map[string]interface{})
			id, _ := node["id"].(string)
			r, ok := raw[id].(map[string]interface{})
			if !ok {
				return path, false, true
			}
			withID := make(map[string]interface{}, len(r)+1)
			for k, v := range r {
				withID[k] = v
			}
			withID["id"] = id
			if p, ok := bound(withID, node, path.member(id)); !ok {
				return p, false, true
			}
		}
		return path, true, true
	}
	return boundTypeMap(raw, items, path)
}

// boundTypeMap compares a raw map the own context reads as a type map (keys
// are types, values nodes or node references) with the known nodes, as a
// multiset: the map key is one more type of each node under it.
func boundTypeMap(raw map[string]interface{}, items []interface{}, path *place) (*place, bool, bool) {
	if len(raw) == 0 {
		return path, false, false // an empty node, not a map
	}
	if _, isNode := raw["id"]; isNode {
		return path, false, false
	}
	if _, isNode := raw["type"]; isNode {
		return path, false, false
	}
	known := map[string]bool{}
	for _, it := range items {
		m, ok := it.(map[string]interface{})
		if !ok {
			return path, false, false
		}
		for _, t := range values(m["type"]) {
			if s, ok := t.(string); ok {
				known[s] = true
			}
		}
	}
	for k := range raw {
		if !known[k] {
			return path, false, false
		}
	}
	var nodes []map[string]interface{}
	for _, t := range sortedKeys(raw) {
		for _, v := range values(raw[t]) {
			switch n := v.(type) {
			case string:
				nodes = append(nodes, map[string]interface{}{"id": n, "type": t})
			case map[string]interface{}:
				node := make(map[string]interface{}, len(n)+1)
				for k, e := range n {
					node[k] = e
				}
				node["type"] = append([]interface{}{t}, values(n["type"])...)
				nodes = append(nodes, node)
			default:
				return path, false, true
			}
		}
	}
	if len(nodes) != len(items) {
		return path, false, true
	}
	// Both sides come from the same raw map: json-gold reads a type map's keys
	// in sorted order (the REC orders them only when ordered is true, §5.1.2
	// step 13.8.3) and keeps each key's array order, as sortedKeys does, so
	// node i stands for item i.
	for i, n := range nodes {
		if _, ok := bound(n, items[i], path); !ok {
			return path, false, true
		}
	}
	return path, true, true
}

// sameLanguageValues compares two lists of language values as sets: a
// language map has no order.
func sameLanguageValues(a, b []interface{}) bool {
	if len(a) != len(b) {
		return false
	}
	text := func(v interface{}) string {
		if s, ok := v.(string); ok {
			return s
		}
		return fmt.Sprint(v)
	}
	// Each tag gets a number, looked up once for a run of values under it and
	// not once for each value.
	type tagged struct {
		tag   int
		value string
	}
	numbers := map[string]int{"": 0}
	last, number := "", 0
	key := func(v interface{}) tagged {
		m := v.(map[string]interface{})
		if tag := text(m["@language"]); tag != last {
			lower := strings.ToLower(tag)
			if _, ok := numbers[lower]; !ok {
				numbers[lower] = len(numbers)
			}
			last, number = tag, numbers[lower]
		}
		return tagged{number, text(m["@value"])}
	}
	seen := map[tagged]int{}
	for _, v := range a {
		seen[key(v)]++
	}
	for _, v := range b {
		k := key(v)
		if seen[k] == 0 {
			return false
		}
		seen[k]--
	}
	return true
}

// nullElement returns the path of the first null array element in raw that
// the own form does not have at that path.
func nullElement(raw, own interface{}, path *place) (*place, bool) {
	switch t := raw.(type) {
	case map[string]interface{}:
		o, _ := own.(map[string]interface{})
		for _, k := range sortedKeys(t) {
			if p, found := nullElement(t[k], o[k], path.member(k)); found {
				return p, true
			}
		}
	case []interface{}:
		o, isArray := own.([]interface{})
		if !isArray && len(t) == 1 {
			o = []interface{}{own} // compactArrays wrote the element alone
		}
		for i, e := range t {
			if e == nil {
				// Only a JSON literal keeps a null: the own form then holds
				// this exact array. Each such array is compared once, so the
				// walk stays linear in the size of the document.
				if isArray && reflect.DeepEqual(t, o) {
					return path, false
				}
				return path.element(i), true
			}
		}
		for i, e := range t {
			var oe interface{}
			if len(o) == len(t) {
				oe = o[i]
			}
			if p, found := nullElement(e, oe, path.element(i)); found {
				return p, true
			}
		}
	}
	return path, false
}

// examplesVocab is the @vocab of the bundled examples context. undefined-terms/v2
// has an @vocab too, but no bundled term typed @vocab takes a value from it, so
// a node reference compacts relative to the examples vocabulary only.
const examplesVocab = "https://www.w3.org/ns/credentials/examples#"

// isJSONLiteral reports a value object of type @json ("type" is the bundled
// alias of @type).
func isJSONLiteral(v map[string]interface{}) bool {
	return v["@type"] == "@json" || v["type"] == "@json"
}

// valueOf returns the @value of a raw value object, or raw itself.
func valueOf(raw interface{}) interface{} {
	if m, ok := raw.(map[string]interface{}); ok {
		if v, isValue := m["@value"]; isValue {
			return v
		}
	}
	return raw
}

// single reads a single-value property as the SDK readers do: an object is
// read for its id (issuer may be an object holding an id).
func single(v interface{}) interface{} {
	if m, ok := v.(map[string]interface{}); ok {
		return m["id"]
	}
	return v
}

// sameTypes reports whether raw has as many types as known and holds every
// known type that is a bundled term rather than an IRI. A value that is not a
// string names no type. raw may hold one: the walk also comes to a member named
// type that is another property, under a context that redefines the name, or
// that is data in a JSON literal, such as a JSON Schema.
func sameTypes(raw, known interface{}) bool {
	r, k := values(raw), values(known)
	if len(r) != len(k) {
		return false
	}
	have := make(map[string]bool, len(r))
	for _, t := range r {
		if s, ok := t.(string); ok {
			have[s] = true
		}
	}
	for _, t := range k {
		if s, ok := t.(string); ok && !isIRI(s) && !have[s] {
			return false
		}
	}
	return true
}

// sortedKeys gives the walks a fixed order, so the same document always fails
// on the same path.
func sortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func isIRI(s string) bool { return strings.Contains(s, ":") }

// sameValue reports whether a raw value says what a compacted value says. A
// member whose value is null (which expansion drops) or an empty array (which,
// outside a @list container, yields no triple) is ignored. Unless single is set, a
// one-element array equals its element, as compactArrays makes it for a term
// with no @set or @list container (JSON-LD 1.1 API §6.1.2 step 3.4), and an
// object holding only a string id equals that id, as value compaction of an
// @id-typed term makes it (§6.3.2 step 6.1). single is for a property VC Data
// Model 2.0 §6 requires as a single value (issuer, validFrom, validUntil): an
// array is not its compacted form.
func sameValue(raw, compacted interface{}, single bool) bool {
	if single {
		if _, isArray := raw.([]interface{}); isArray {
			return false
		}
	}
	return reflect.DeepEqual(normalize(raw), normalize(compacted))
}

// sameOwnForm is sameValue for a raw value and its own form, less the case of
// its language tags: json-gold writes a tag in lower case, as JSON-LD 1.1 API
// §5.1.2 allows, and the case carries no meaning (RFC 5646 §2.1.1).
func sameOwnForm(raw, own interface{}) bool {
	r, o := normalize(raw), normalize(own)
	return reflect.DeepEqual(withOwnTags(r, o), o)
}

// withOwnTags returns raw with each language tag written as own writes it. Both
// are normalized. A tag is a key of a language map, whose values are strings,
// or the member of a value object that own holds in lower case: @language or an
// alias of it, the only member expansion lowers. A value object that aliases
// @value too is not recognized, so an upper-case tag in it is refused.
func withOwnTags(raw, own interface{}) interface{} {
	switch r := raw.(type) {
	case map[string]interface{}:
		o, ok := own.(map[string]interface{})
		if !ok {
			return raw
		}
		_, isValue := o["@value"]
		out := make(map[string]interface{}, len(r))
		for k, v := range r {
			if _, named := o[k]; !named && isText(v) && isText(o[strings.ToLower(k)]) {
				k = strings.ToLower(k)
			}
			if s, isString := v.(string); isString && isValue && o[k] == strings.ToLower(s) {
				v = o[k]
			}
			out[k] = withOwnTags(v, o[k])
		}
		return out
	case []interface{}:
		o, ok := own.([]interface{})
		if !ok || len(o) != len(r) {
			return raw
		}
		out := make([]interface{}, len(r))
		for i, v := range r {
			out[i] = withOwnTags(v, o[i])
		}
		return out
	}
	return raw
}

// isText reports whether v is a string or a list of strings, as the values of
// a language map are.
func isText(v interface{}) bool {
	for _, e := range values(v) {
		if _, ok := e.(string); !ok {
			return false
		}
	}
	return v != nil
}

// values returns v as a list: an array as it is, nil as none, any other value
// as a list of one.
func values(v interface{}) []interface{} {
	switch t := v.(type) {
	case nil:
		return nil
	case []interface{}:
		return dropNulls(t)
	default:
		return []interface{}{t}
	}
}

// noValue reports whether v is null or an array of such values, what
// normalize turns into nil, without walking objects: unnamed asks it at every
// level, so it must not cost the size of the subtree.
func noValue(v interface{}) bool {
	switch t := v.(type) {
	case nil:
		return true
	case []interface{}:
		for _, e := range t {
			if !noValue(e) {
				return false
			}
		}
		return true
	}
	return false
}

// dropNulls returns a without its null elements, which expansion drops
// (JSON-LD 1.1 API §5.1.2, array expansion).
func dropNulls(a []interface{}) []interface{} {
	for i, e := range a {
		if e == nil {
			out := append([]interface{}{}, a[:i]...)
			for _, e := range a[i+1:] {
				if e != nil {
					out = append(out, e)
				}
			}
			return out
		}
	}
	return a
}

// unwrap returns the element of a one-element array, nil for an empty one.
func unwrap(v interface{}) interface{} {
	if a, ok := v.([]interface{}); ok {
		a = dropNulls(a)
		switch len(a) {
		case 0:
			return nil
		case 1:
			return a[0]
		}
	}
	return v
}

func normalize(v interface{}) interface{} {
	switch val := v.(type) {
	case []interface{}:
		val = dropNulls(val)
		switch len(val) {
		case 0:
			return nil
		case 1:
			return normalize(val[0])
		}
		out := make([]interface{}, len(val))
		for i, e := range val {
			out[i] = normalize(e)
		}
		return out
	case map[string]interface{}:
		out := make(map[string]interface{}, len(val))
		for k, e := range val {
			if n := normalize(e); n != nil {
				out[k] = n
			}
		}
		if id, ok := out["id"].(string); ok && len(out) == 1 {
			return id
		}
		return out
	default:
		return v
	}
}
