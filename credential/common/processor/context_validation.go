package processor

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// ErrUnknownContext signals that a document whose proof is over its RDF names
// a @context the verifier has not approved (VC Data Integrity 1.0 §4.6).
var ErrUnknownContext = errors.New("document names a context the verifier has not approved")

// ValidateContext is the context validation of VC Data Integrity 1.0 §4.6,
// without recompaction, for a document whose proof is over its RDF: such a
// proof does not cover @context, so whoever holds the document can rewrite it
// and change what each name means while the proof still holds.
//
// The @context ctx passes when every entry is a context this SDK bundles, or
// when it is equal, as JSON, to one of approved: the @context values the
// application knows. Anything else, no @context, an inline context or a URL
// the SDK does not bundle, is refused with ErrUnknownContext.
//
// What it leaves to others: a @context below the root, outside the proof
// (whose @context the suite replaces), is refused by the compacted form check
// (ErrNotCompactedForm). Bundled contexts are served from embedded copies,
// but a URL in an approved value is loaded like any context: pinning what it
// serves (§4.6, the check of each context file) is the caller's, through the
// HTTP client of SetDocumentLoaderHTTPClient. Bundled contexts pass in any
// combination, as a loader that serves only approved contexts would (§2.4.1),
// so a holder can drop any context but the base one and write its terms under
// their full IRIs: only a term the base context (credentials v1 or v2) defines
// is safe to read by name; any other is read by its IRI or after expansion.
// The base comes first by the data model check, which WithLegacyDocuments
// skips: there a holder can swap credentials/v2 for v1 and hide the terms only
// v2 defines, so such a caller checks @context[0] before reading them.
func ValidateContext(ctx interface{}, approved []interface{}) error {
	entries := contextEntries(ctx)
	if len(entries) == 0 {
		return fmt.Errorf("%w: the document has no @context (VC Data Integrity 1.0 §4.6)", ErrUnknownContext)
	}
	unknown := -1
	for i, e := range entries {
		if !isBundled(e) {
			unknown = i
			break
		}
	}
	if unknown < 0 {
		return nil
	}
	got, err := normalizeJSON(ctx)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnknownContext, err)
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
	return fmt.Errorf("%w: @context entry %d (%s) is not a context the SDK bundles, and the whole @context is not one approved (VC Data Integrity 1.0 §4.6)",
		ErrUnknownContext, unknown, errtext.Value(entries[unknown]))
}

// isBundled reports whether a @context entry is the URL of a context this SDK
// bundles.
func isBundled(entry interface{}) bool {
	url, ok := entry.(string)
	if !ok {
		return false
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
