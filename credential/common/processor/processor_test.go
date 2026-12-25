package processor_test

import (
	"context"
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// Every function that takes JSONLDOptions hands them on: with a loader for a
// context the SDK does not bundle it succeeds, without one it says so, and a
// limit it reads is applied.
func TestOptionsReachTheEngine(t *testing.T) {
	const url = "https://contexts.invalid/a"
	loader := processor.JSONLDOptions{ContextLoader: func(context.Context, string) ([]byte, error) {
		return []byte(`{"@context":{"term":"https://example.org/term"}}`), nil
	}}
	doc := func() map[string]interface{} {
		return map[string]interface{}{"@context": url, "@id": "urn:x", "term": "v"}
	}
	expanded := []interface{}{map[string]interface{}{
		"@id": "urn:x", "https://example.org/term": []interface{}{map[string]interface{}{"@value": "v"}},
	}}
	for name, call := range map[string]func(o processor.JSONLDOptions) error{
		"CanonicalizeWithIdMap": func(o processor.JSONLDOptions) error {
			_, _, err := processor.CanonicalizeWithIdMap(doc(), o)
			return err
		},
		"Canonicalize":         func(o processor.JSONLDOptions) error { _, err := processor.Canonicalize(doc(), o); return err },
		"CanonicalizeNQuads":   func(o processor.JSONLDOptions) error { _, err := processor.CanonicalizeNQuads(doc(), o); return err },
		"CanonicalizeDocument": func(o processor.JSONLDOptions) error { _, err := processor.CanonicalizeDocument(doc(), o); return err },
		"CanonicalizeDocumentLossless": func(o processor.JSONLDOptions) error {
			_, err := processor.CanonicalizeDocumentLossless(doc(), o)
			return err
		},
		"ExpandJSONLD":    func(o processor.JSONLDOptions) error { _, err := processor.ExpandJSONLD(doc(), o); return err },
		"CompactJSONLD":   func(o processor.JSONLDOptions) error { _, err := processor.CompactJSONLD(expanded, url, o); return err },
		"ToRDFNQuads":     func(o processor.JSONLDOptions) error { _, err := processor.ToRDFNQuads(doc(), o); return err },
		"ToNQuads":        func(o processor.JSONLDOptions) error { _, err := processor.ToNQuads(doc(), o); return err },
		"ValidateContext": func(o processor.JSONLDOptions) error { return processor.ValidateContext(url, nil, o) },
	} {
		if err := call(loader); err != nil {
			t.Errorf("%s with a loader: %v", name, err)
		}
		if err := call(processor.JSONLDOptions{}); !errors.Is(err, processor.ErrNoContextLoader) {
			t.Errorf("%s without one: err = %v, want ErrNoContextLoader", name, err)
		}
	}
	if err := processor.CheckJSONLDLimits(doc(), processor.JSONLDLimits{MaxValues: 1}); !errors.Is(err, processor.ErrTooManyValues) {
		t.Errorf("CheckJSONLDLimits: err = %v, want ErrTooManyValues", err)
	}
}
