package ldproc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// ErrUnknownContext is documented at processor.ErrUnknownContext, its public name.
var ErrUnknownContext = errors.New("document names a context the verifier has not approved")

// ErrEmptyContext is documented at processor.ErrEmptyContext, its public name.
var ErrEmptyContext = fmt.Errorf("%w: the @context is empty or missing", ErrUnknownContext)

// ErrInvalidContextEntry is documented at processor.ErrInvalidContextEntry, its public name.
var ErrInvalidContextEntry = fmt.Errorf("%w: the @context holds an entry that is not a context", ErrUnknownContext)

// ValidateContext is documented at processor.ValidateContext, its public name.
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
			return fmt.Errorf("%w: @context entry %d: %w", ErrUnknownContext, i, asReleased(err))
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
