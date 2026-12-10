package processor

import (
	"errors"
	"fmt"

	"github.com/pilacorp/json-gold/ld"
)

// ErrNotCompactedForm signals that a verified document's JSON does not say, for
// a property the SDK reads by name, what its signed JSON-LD meaning says. A
// holder rewrote it into an equivalent form (an alias, a full IRI, @nest) that
// the proof still accepts but that hides or changes the property.
var ErrNotCompactedForm = errors.New("document is not in compacted form")

// CompactedForms expands body (a document without its proof) once and compacts
// it against its own @context and against the known context: the entries of
// its @context that are contexts this SDK bundles.
//
// The known form is the recompaction of VC Data Integrity 1.0 §4.6 step 3.1;
// §4.6 leaves the set of known contexts to the application, and this SDK takes
// its bundled contexts that the document names. The holder writes the
// document's @context, so a compaction against it says whatever an alias in it
// makes it say. An inline context or one this SDK does not bundle is left
// out, so terms it defines come out of the known form as full or compact IRIs,
// and a bundled term an alias renamed comes back under its name.
//
// Expansion drops terms no context defines (JSON-LD 1.1 API §5.1.2 step 13.3):
// a raw value under such a term then has nothing to match and the document is
// refused. It applies the same inline-context limit as ExpandJSONLD.
//
// limits, when given, bounds the work of its expansion and compactions
// (JSONLDLimits).
func CompactedForms(body map[string]interface{}, limits ...JSONLDLimits) (own, known map[string]interface{}, err error) {
	defer finishJSONLD(&err, "compact document form")
	f, err := expandForm(body, limits)
	if err != nil {
		return nil, nil, err
	}
	if known, err = compactFrom(f.expanded, f.known, f.limits); err != nil {
		return nil, nil, err
	}
	// A @context of bundled contexts only is its own known context: the two
	// compactions would be the same.
	if len(f.known) == len(contextEntries(f.own)) {
		return known, known, nil
	}
	if own, err = compactFrom(f.expanded, f.own, f.limits); err != nil {
		return nil, nil, err
	}
	return own, known, nil
}

// KnownForm is CompactedForms for a caller that compares with the known form
// alone: it saves the compaction against the document's own @context.
func KnownForm(body map[string]interface{}, limits ...JSONLDLimits) (known map[string]interface{}, err error) {
	defer finishJSONLD(&err, "compact document form")
	f, err := expandForm(body, limits)
	if err != nil {
		return nil, err
	}
	return compactFrom(f.expanded, f.known, f.limits)
}

// form is an expanded document with the contexts to compact it against.
type form struct {
	expanded []interface{}
	own      interface{}   // the document's @context
	known    []interface{} // its entries this SDK bundles
	limits   JSONLDLimits
}

func expandForm(body map[string]interface{}, limits []JSONLDLimits) (form, error) {
	l, err := limitsFor(body, limits)
	if err != nil {
		return form{}, fmt.Errorf("compact document form: %w", err)
	}
	if body, err = standardizeForCanonicalization(body); err != nil {
		return form{}, fmt.Errorf("compact document form: %w", err)
	}
	ctx, ok := body["@context"]
	if !ok || ctx == nil {
		return form{}, fmt.Errorf("%w: no @context", ErrNotCompactedForm)
	}
	known := knownContext(ctx)
	if len(known) == 0 {
		return form{}, fmt.Errorf("%w: @context names no context this SDK knows", ErrNotCompactedForm)
	}
	expanded, err := expandPermissive(body, l)
	if err != nil {
		return form{}, fmt.Errorf("compact document form: %w", err)
	}
	// RDF conversion drops a node with a relative id, and a relative type, so
	// a proof made without safe mode (legacy hex) signs neither, while both
	// compacted forms would show them.
	for _, check := range []func(interface{}) error{rejectRelativeIDs, checkExpandedTypes} {
		if err := check(expanded); err != nil {
			return form{}, fmt.Errorf("%w: %s", ErrNotCompactedForm, err.Error())
		}
	}
	return form{expanded: expanded, own: ctx, known: known, limits: l}, nil
}

func compactFrom(expanded []interface{}, ctx interface{}, limits JSONLDLimits) (map[string]interface{}, error) {
	out, err := compactJSONLD(expanded, ctx, limits)
	if err != nil {
		return nil, fmt.Errorf("compact document form: %w", err)
	}
	return out, nil
}

// contextEntries returns the entries of a @context value.
func contextEntries(ctx interface{}) []interface{} {
	switch c := ctx.(type) {
	case []interface{}:
		return c
	case nil:
		return nil
	default:
		return []interface{}{c}
	}
}

// knownContext returns the string entries of ctx that are bundled contexts, in
// their order. The examples context is among them: it maps every term through
// @vocab to https://www.w3.org/ns/credentials/examples#, and issuers write
// their claims under it.
func knownContext(ctx interface{}) []interface{} {
	var out []interface{}
	for _, e := range contextEntries(ctx) {
		if isBundled(e) {
			out = append(out, e)
		}
	}
	return out
}

// expandPermissive expands std, a document standardizeForCanonicalization
// returned, without SafeMode, under the
// same inline-context limit ExpandJSONLD applies, since this runs on every
// verified document whatever proof suite verified it.
func expandPermissive(std map[string]interface{}, limits JSONLDLimits) (result []interface{}, err error) {
	defer finishJSONLD(&err, "expand")
	opts := ld.NewJsonLdOptions("")
	opts.Algorithm = ld.AlgorithmURDNA2015
	opts.DocumentLoader = newContextBudget()
	limits.apply(opts)
	if err := limitInlineContexts(opts, std); err != nil {
		return nil, fmt.Errorf("expand: %w", err)
	}
	out, err := ld.NewJsonLdProcessor().Expand(std, opts)
	if err != nil {
		return nil, fmt.Errorf("expand: %w", err)
	}
	return out, nil
}
