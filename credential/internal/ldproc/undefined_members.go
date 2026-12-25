package ldproc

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
	contexts := &scopedContexts{contextBudget: opts.DocumentLoader.(*contextBudget)}
	opts.DocumentLoader = contexts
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
			if active, err = contexts.apply(active, def); err != nil {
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

// scopedContextURL is where scopedContexts serves the context being applied.
const scopedContextURL = "scoped-context:"

// scopedContexts applies the scoped context of a term as expansion does:
// against the URL of the context that defines the term (JSON-LD 1.1 API §5.1.2
// step 11.2). ld.Context.Parse takes no such URL, but it reads a remote context
// against the document's own, with @import and the terms that brings included.
// So each entry is served to it as a remote context, and counts as one on the
// budget: every Parse copies all the terms active so far.
type scopedContexts struct {
	*contextBudget
	serving *ld.RemoteDocument
}

// LoadDocument implements ld.DocumentLoader.
func (s *scopedContexts) LoadDocument(url string) (*ld.RemoteDocument, error) {
	if url == scopedContextURL && s.serving != nil {
		return s.serving, nil
	}
	return s.contextBudget.LoadDocument(url)
}

// apply returns active with def's scoped context applied.
func (s *scopedContexts) apply(active *ld.Context, def *ld.TermDefinition) (*ld.Context, error) {
	var err error
	for _, entry := range ld.Arrayify(def.Context) {
		if s.loads++; s.loads > maxContextLoads {
			return nil, &contextOverflowError{cause: fmt.Errorf(
				"the document's types apply too many scoped contexts: limit is %d, the contexts loaded included", maxContextLoads)}
		}
		// @base is ignored in a remote context, and this one is not remote.
		// One that @import brings stays ignored: a relative @vocab beside it
		// then reports members that expansion keeps.
		if m, isMap := entry.(map[string]interface{}); isMap {
			if base, has := m["@base"]; has {
				if active, err = active.Parse(map[string]interface{}{"@base": base}); err != nil {
					return nil, err
				}
			}
		}
		s.serving = &ld.RemoteDocument{DocumentURL: def.BaseURL, Document: map[string]interface{}{"@context": entry}}
		if active, err = active.Parse(scopedContextURL); err != nil {
			return nil, err
		}
	}
	return active, nil
}

func asList(v interface{}) []interface{} {
	if list, isList := v.([]interface{}); isList {
		return list
	}
	return []interface{}{v}
}
