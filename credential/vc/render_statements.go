package vc

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/pilacorp/go-credential-sdk/credential/internal/compactform"
	"github.com/pilacorp/go-credential-sdk/credential/internal/relatedresource"
)

// dropProofs removes the proofs of an expanded credential. A second proof is of
// whoever added it, so what it says of a template is not the issuer's statement.
func dropProofs(expanded []any) {
	for _, item := range expanded {
		if root, ok := item.(map[string]any); ok {
			delete(root, "https://w3id.org/security#proof")
		}
	}
}

// eachStatement calls visit for every member of every object of v that has an
// id: a credential in expanded form, where member is an IRI, or as decoded from
// JSON. A literal is data, not objects, and null states nothing. The member skip,
// when there is one, is not entered.
func eachStatement(v any, skip string, visit func(id, member string, value any)) {
	switch t := v.(type) {
	case []any:
		for _, item := range t {
			eachStatement(item, skip, visit)
		}
	case map[string]any:
		id, _ := t["id"].(string)
		if expanded, ok := t["@id"].(string); ok {
			id = expanded
		}
		for _, member := range slices.Sorted(maps.Keys(t)) {
			value := t[member]
			if member == "@value" || member == skip || value == nil {
				continue
			}
			if id != "" {
				visit(id, member, value)
			}
			eachStatement(value, skip, visit)
		}
	}
}

// statedDigests returns the digests doc states for any resource, nil when it
// states none.
func statedDigests(doc any) relatedresource.Digests {
	// By id first: Add parses a URL, and one object can state any number of digests.
	type stated struct {
		id             string
		sri, multibase []string
	}
	var all []*stated
	byID := map[string]*stated{}
	eachStatement(doc, "", func(id, name string, value any) {
		member := compactform.LocalName(name)
		if member != "digestSRI" && member != "digestMultibase" {
			return
		}
		s := byID[id]
		if s == nil {
			s = &stated{id: id}
			byID[id], all = s, append(all, s)
		}
		if member == "digestSRI" {
			s.sri = appendStrings(s.sri, value)
		} else {
			s.multibase = appendStrings(s.multibase, value)
		}
	})
	digests := relatedresource.Digests{}
	for _, s := range all {
		digests.Add(s.id, s.sri, s.multibase)
	}
	if len(digests) == 0 {
		return nil
	}
	return digests
}

// appendStrings appends to values the strings of a digest member, one or a list, in
// JSON or in expanded form. An empty string states no digest, as in
// TemplateReference.DigestMultibase; what is no string becomes "", which Check
// refuses as malformed.
func appendStrings(values []string, v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return values
		}
		return append(values, t)
	case []any:
		for _, item := range t {
			values = appendStrings(values, item)
		}
		return values
	case map[string]any:
		if list, isList := t["@list"]; isList {
			return appendStrings(values, list)
		}
		if literal, isLiteral := t["@value"]; isLiteral {
			return appendStrings(values, literal) // a list under a term of type @json
		}
	}
	return append(values, "")
}

// defaultedMembers are the members of a renderMethod entry whose absence means
// something to a renderer: without renderProperty the template gets the whole
// credential, without template the method is fetched from its id.
var defaultedMembers = []string{"renderProperty", "template"}

// memberOf names a member of the render method id.
type memberOf struct{ id, member string }

// renderMethodNodes is the renderMethod of a credential in expanded form, to hold
// each entry to what the credential states for it. JSON-LD reads all objects of a
// graph with one id as one node (JSON-LD 1.1 §9.2), so a proof over the RDF covers
// a member of an entry but not the object, or the name, it is written under.
type renderMethodNodes struct {
	nodes []any
	// stated holds, for each node with an id, all values the credential states of
	// the defaultedMembers for that id, in the node or elsewhere, each with its IRI.
	stated map[memberOf]map[string]bool
}

// renderMethodIRI is the IRI of renderMethod in a VC Data Model 2.0 credential:
// that context protects the term, so another member with the same ending is of
// another vocabulary. VC 1.1 does not define renderMethod, so there every member
// with that ending counts.
const renderMethodIRI = "https://www.w3.org/2018/credentials#renderMethod"

// readRenderMethodNodes reads a credential in expanded form; v2 is whether its
// @context starts with the one of VC Data Model 2.0.
func readRenderMethodNodes(expanded []any, v2 bool) renderMethodNodes {
	n := renderMethodNodes{stated: map[memberOf]map[string]bool{}}
	for _, item := range expanded {
		root, _ := item.(map[string]any)
		if own, stated := root[renderMethodIRI]; v2 && stated {
			n.nodes = append(n.nodes, itemsOf(own)...)
			continue
		}
		for _, member := range slices.Sorted(maps.Keys(root)) {
			if compactform.LocalName(member) == "renderMethod" {
				n.nodes = append(n.nodes, itemsOf(root[member])...)
			}
		}
	}
	for _, item := range n.nodes {
		node, _ := item.(map[string]any)
		if id, _ := node["@id"].(string); id != "" {
			for _, member := range defaultedMembers {
				n.stated[memberOf{id, member}] = map[string]bool{}
			}
		}
	}
	// A named graph holds other statements, of the same id too.
	eachStatement(expanded, "@graph", func(id, name string, value any) {
		if values := n.stated[memberOf{id, compactform.LocalName(name)}]; values != nil {
			for _, item := range itemsOf(value) {
				values[name+" "+valueKey(item)] = true
			}
		}
	})
	return n
}

// check refuses method, read from entry, number i of the renderMethod of the
// document, unless it has by name all that the credential states of
// defaultedMembers for it.
// Verify has a like rule for the members it takes a default for
// (compactform.Rules.Defaulted), which refuses a repeat too.
func (n renderMethodNodes) check(i int, entry map[string]any, method RenderMethod, entries int) error {
	if len(n.nodes) == 0 {
		return nil // not read, or the IRI of renderMethod has another ending
	}
	if len(n.nodes) != entries {
		return fmt.Errorf("%w: renderMethod does not hold every render method the credential states under that name", ErrNotCompactedForm)
	}
	node, _ := n.nodes[i].(map[string]any)
	id, _ := node["@id"].(string)
	named := map[string][]string{} // the values the method has by name
	if method.RenderProperty != nil {
		named["renderProperty"] = method.RenderProperty
	}
	if method.Template != nil {
		named["template"] = []string{textOf(entry["template"])}
	}
	for _, member := range defaultedMembers {
		byName, isNamed := named[member]
		values, count := valuesOf(node, member, byName)
		// More than by name: a second name stands for the same IRI, and a holder can
		// swap the two. Fewer: the IRI of the term has another ending.
		underAnotherName := count > len(byName) || !isNamed && len(values) > 0
		inAnotherObject := id != "" && len(values) != len(n.stated[memberOf{id, member}])
		if underAnotherName || inAnotherObject {
			return fmt.Errorf("%w: the credential states a %s for this render method that its renderMethod entry does not have under that name; the issuer must write it there", ErrNotCompactedForm, member)
		}
	}
	return nil
}

// valuesOf returns the values of member in an expanded node, never nil, each with its
// IRI, and how many the IRI of the entry's own term has, without those that only say
// a list is empty. More than one IRI can end in member: the entry's own is one that
// has every value the entry has by name, byName, and the others are taken to be of
// another vocabulary. That holds while the contexts the application approves agree on
// the IRI of the term. When none has them all, since a context can rewrite a value,
// the IRI with the most counts.
func valuesOf(node map[string]any, member string, byName []string) (values map[string]bool, count int) {
	values = map[string]bool{}
	own, most := -1, 0
	for name, value := range node {
		if compactform.LocalName(name) != member {
			continue
		}
		n, texts, emptyList := 0, map[string]bool{}, false
		for _, item := range itemsOf(value) {
			values[name+" "+valueKey(item)] = true
			if inner, isList := listOf(item); isList && len(inner) == 0 {
				emptyList = true
				continue
			}
			n++
			texts[textOf(item)] = true
		}
		hasAll := emptyList || len(byName) > 0
		for _, text := range byName {
			hasAll = hasAll && texts[text]
		}
		if hasAll {
			own = max(own, n)
		}
		most = max(most, n)
	}
	if own < 0 {
		return values, most
	}
	return values, own
}

// textOf returns the text of a value: a string, or the id of an object, in expanded
// form or as written in the credential.
func textOf(item any) string {
	object, isObject := item.(map[string]any)
	if !isObject {
		text, _ := item.(string)
		return text
	}
	if literal, isLiteral := object["@value"]; isLiteral {
		return textOf(literal)
	}
	if id, ok := object["@id"].(string); ok {
		return id
	}
	id, _ := object["id"].(string)
	return id
}

// itemsOf returns the values of a member in expanded form, with those of a list in
// its place. An empty list stays: unlike an empty set, a proof covers it.
func itemsOf(v any) []any {
	var items []any
	list, _ := v.([]any)
	for _, item := range list {
		if inner, isList := listOf(item); isList && len(inner) > 0 {
			items = append(items, inner...)
		} else {
			items = append(items, item)
		}
	}
	return items
}

// listOf returns the values of an expanded item that is a list, by @list or as a
// JSON literal.
func listOf(item any) ([]any, bool) {
	object, _ := item.(map[string]any)
	if list, ok := object["@list"].([]any); ok {
		return list, true
	}
	list, ok := object["@value"].([]any)
	return list, ok
}

// valueKey returns a text that two expanded values share when they are the same:
// the id of an object that has one, else the JSON of a literal. All others share
// "": an entry that decodes has none but an empty list, and encoding them would
// cost the size of all they hold at every level.
func valueKey(item any) string {
	if object, ok := item.(map[string]any); ok {
		if id, ok := object["@id"].(string); ok {
			return id
		}
		if _, isLiteral := object["@value"]; !isLiteral {
			return ""
		}
	}
	encoded, _ := json.Marshal(item) // decoded JSON, or data the entry was encoded from
	return string(encoded)
}
