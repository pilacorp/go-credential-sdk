package processor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// ErrUnknownContext signals that a document whose proof is over its RDF names
// a @context the verifier has not approved (VC Data Integrity 1.0 §4.6).
var ErrUnknownContext = errors.New("document names a context the verifier has not approved")

// ErrEmptyContext is the ErrUnknownContext of a document with no @context, or
// of a @context that is null or an empty array: approving a value does not
// help, there is no context to approve. A credential with no @context at its
// root fails the data model check of vc Verify first.
var ErrEmptyContext = fmt.Errorf("%w: the @context is empty or missing", ErrUnknownContext)

// ErrInvalidContextEntry is the ErrUnknownContext of a @context, not
// approved, with an entry that is a number, a boolean or an array. At a node
// such an entry is never a context (JSON-LD 1.1 §9.16, @context), so
// approving it would not help: the document fails canonicalization. Inside a
// @json value, which no processor reads, approving it does help.
var ErrInvalidContextEntry = fmt.Errorf("%w: the @context holds an entry that is not a context", ErrUnknownContext)

// ValidateContext is the context validation of VC Data Integrity 1.0 §4.6,
// without recompaction, for a document whose proof is over its RDF: such a
// proof does not cover @context, so whoever holds the document can rewrite it
// and change what each name means while the proof still holds.
//
// The @context ctx passes when it is equal, as JSON, to one of approved, the
// @context values the application knows, or when every entry is a URL that this
// SDK bundles or that the ContextLoader of options answers. Such a loader is
// the list of the contexts the application approves (§2.4.1), and they pass in
// any combination with the bundled ones. A loader that answers every URL
// approves every context: whoever holds the document can then name one of
// their own, and the proof still holds. An inline context passes only as part
// of an approved value. Anything else is refused with ErrUnknownContext.
//
// No @context is ErrEmptyContext, and a @context not approved with an entry
// that is a number, a boolean or an array is ErrInvalidContextEntry, both
// ErrUnknownContext too. A URL that is not bundled is also ErrContextLoad or
// ErrContextOverflow when the loader does not answer it, and
// ErrNoContextLoader when there is none. Approval is judged before the type of
// the entries: an approved value passes whatever they are. An empty @context
// (null or []) is refused before approval, inside a @json value too: approving
// one would approve a context reset wherever it stands. A @context built in Go
// ([]string, typed maps) is judged as the JSON it encodes to.
//
// It judges one @context. vc Verify, vp Verify and the status list check run
// it on every @context of a document before they check its proof, in proofs,
// carried credentials and @json values too; a direct caller walks the document
// itself. An approved @context in the document's own body, outside its root
// proof and @json values, is then still refused by the compacted form check
// (ErrNotCompactedForm), which WithLegacyDocuments lifts for a hex proof.
//
// What it leaves to others: what the loader returns for a URL is the caller's
// to pin (§4.6, the check of each context file), and a URL inside an approved
// value goes to the loader only when the document is processed. Since bundled
// and loaded contexts pass in any combination, a holder can drop any context
// but the base one and write its terms under their full IRIs: only a term the
// base context (credentials v1 or v2) defines is safe to read by name; any
// other is read by its IRI or after expansion. The base comes first by the data
// model check, which WithLegacyDocuments skips: there a holder can swap
// credentials/v2 for v1 and hide the terms only v2 defines, so such a caller
// checks @context[0] before reading them.
//
// Besides the loader, options may count the spellings of
// JSONLDOptions.LegacyContextSpellings as bundled; its limits are not read.
func ValidateContext(ctx interface{}, approved []interface{}, options ...JSONLDOptions) error {
	o, err := optionsFor(nil, options)
	if err != nil {
		return err
	}
	if firstUnbundled(contextEntries(ctx), o.legacyContextSpellings) < 0 {
		return nil
	}
	// A @context built in Go ([]string, typed maps) is judged as the JSON it
	// encodes to, so every step below reads the decoded value.
	got, err := normalizeJSON(ctx)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnknownContext, err)
	}
	entries := contextEntries(got)
	if len(entries) == 0 {
		return ErrEmptyContext
	}
	if firstUnbundled(entries, o.legacyContextSpellings) < 0 {
		return nil
	}
	for _, a := range approved {
		want, err := normalizeJSON(a)
		if err != nil {
			return fmt.Errorf("approved context: %w", err)
		}
		if reflect.DeepEqual(got, want) {
			return nil
		}
	}
	if err := invalidEntry(got); err != nil {
		return err
	}
	for i, e := range entries {
		if _, isURL := e.(string); !isURL {
			return fmt.Errorf("%w: @context entry %d (%s) is not a URL, and the whole @context is not one approved",
				ErrUnknownContext, i, errtext.Value(e))
		}
	}
	return loadUnbundled(entries, o)
}

// loadUnbundled asks the loader for each URL of entries the SDK does not
// bundle: the loader answers the contexts the application approves (§2.4.1).
func loadUnbundled(entries []interface{}, o JSONLDOptions) error {
	for i, e := range entries {
		if isBundled(e, o.legacyContextSpellings) {
			continue
		}
		if _, err := o.contexts.get(context.Background(), e.(string)); err != nil {
			return fmt.Errorf("%w: @context entry %d: %w", ErrUnknownContext, i, err)
		}
	}
	return nil
}

// firstUnbundled returns the index of the first entry that is not a context
// the SDK bundles, or -1 when there is at least one entry and all are bundled.
func firstUnbundled(entries []interface{}, legacySpellings bool) int {
	if len(entries) == 0 {
		return 0
	}
	for i, e := range entries {
		if !isBundled(e, legacySpellings) {
			return i
		}
	}
	return -1
}

// invalidEntry returns ErrInvalidContextEntry for the first entry of the
// decoded @context got that is a number, a boolean or an array. It reads every
// entry of got, which encoding/json made, so a Go []string is already a list of
// strings and not taken for an array entry.
func invalidEntry(got interface{}) error {
	for i, e := range contextEntries(got) {
		var kind string
		switch e.(type) {
		case float64:
			kind = "a number"
		case bool:
			kind = "a boolean"
		case []interface{}:
			kind = "an array"
		default:
			continue
		}
		return fmt.Errorf("%w: @context entry %d is %s; an entry is a URL, an object or null", ErrInvalidContextEntry, i, kind)
	}
	return nil
}

// isBundled reports whether a @context entry is the URL of a context this SDK
// bundles, or with legacySpellings one of legacyContextURLs.
func isBundled(entry interface{}, legacySpellings bool) bool {
	url, ok := entry.(string)
	if !ok {
		return false
	}
	if bundled, ok := legacyContextURLs[url]; ok && legacySpellings {
		url = bundled
	}
	_, bundled := wellKnownContexts[url]
	return bundled
}

// normalizeJSON returns v as encoding/json decodes it, so that a []string and
// the []interface{} of the same strings compare equal.
func normalizeJSON(v interface{}) (interface{}, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out interface{}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}
