package processor

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pilacorp/json-gold/ld"
)

// UndefinedMembers returns the members of doc, at its root only and in order,
// that its contexts do not define, the contexts its types bring included:
//
//   - a name that expands to no IRI. Expansion leaves such a member out (JSON-LD
//     1.1 API §5.1.2 step 13.3), and ExpandJSONLD refuses the document for it;
//   - an IRI no context maps, through a term or a prefix. Expansion keeps it,
//     but its meaning is in its own name and not in the document's contexts.
//
// options, when given, bounds the work (JSONLDOptions).
func UndefinedMembers(doc map[string]interface{}, options ...JSONLDOptions) (undefined []string, err error) {
	defer finishJSONLD(&err, "undefined members")
	o, err := optionsFor(doc, options)
	if err != nil {
		return nil, fmt.Errorf("undefined members: %w", err)
	}
	std, err := standardizeForCanonicalization(doc)
	if err != nil {
		return nil, fmt.Errorf("undefined members: %w", err)
	}
	opts := sdOptions(o)
	if err := limitInlineContexts(opts, std); err != nil {
		return nil, fmt.Errorf("undefined members: %w", err)
	}
	active, err := ld.NewContext(nil, opts).Parse(std["@context"])
	if err != nil {
		return nil, fmt.Errorf("undefined members: %w", err)
	}

	// §5.1.2 step 11: the types in order, each looked up before any applies.
	var types []string
	for _, t := range asList(std["type"]) {
		if s, isString := t.(string); isString {
			types = append(types, s)
		}
	}
	sort.Strings(types)
	byType := active
	uses := 0
	for _, t := range types {
		if def := byType.GetTermDefinition(t); def != nil && def.HasContext {
			// json-gold counts the uses of an expansion, not of Parse. A type
			// named n times applies its context n times, as it does there.
			if uses++; o.MaxScopedContextUses > 0 && uses > o.MaxScopedContextUses {
				return nil, fmt.Errorf("undefined members: %w: limit is %d", ErrTooManyScopedContextUses, o.MaxScopedContextUses)
			}
			if active, err = active.Parse(def.Context); err != nil {
				return nil, fmt.Errorf("undefined members: %w", err)
			}
		}
	}

	for name := range std {
		iri, err := active.ExpandIri(name, false, true, nil, nil)
		if err != nil {
			return nil, fmt.Errorf("undefined members: %w", err)
		}
		if ld.IsKeyword(iri) || active.GetTermDefinition(name) != nil {
			continue
		}
		if iri == name || !strings.Contains(iri, ":") {
			undefined = append(undefined, name)
		}
	}
	sort.Strings(undefined)
	return undefined, nil
}

func asList(v interface{}) []interface{} {
	if list, isList := v.([]interface{}); isList {
		return list
	}
	return []interface{}{v}
}
