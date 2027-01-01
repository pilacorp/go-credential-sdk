package processor_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	currentld "github.com/pilacorp/json-gold/ld"
	"github.com/piprate/json-gold/ld"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// What v1.15.1 released compiles with the types it was released with.
var (
	_ func(ld.DocumentLoader) processor.ProcessorOpt = processor.WithDocumentLoader

	_ *ld.JsonLdError = processor.ErrContextLoad
	_ *ld.JsonLdError = processor.ErrContextOverflow
	_ error           = processor.ErrContextAddress
	_ error           = processor.ErrContextRequests
)

func TestContextErrors_ReleasedCodes(t *testing.T) {
	if got := processor.ErrContextLoad.Code; got != "loading document failed" {
		t.Errorf("ErrContextLoad.Code = %q", got)
	}
	if got := processor.ErrContextOverflow.Code; got != "context overflow" {
		t.Errorf("ErrContextOverflow.Code = %q", got)
	}
}

// errors.As finds a JSON-LD error in the type v1.15.1 returned. The codes are
// what v1.15.1 returned for the same documents, except the one of a scoped
// context, which it reported as "invalid term definition".
func TestJSONLDErrors_ReleasedType(t *testing.T) {
	type m = map[string]interface{}
	for name, tc := range map[string]struct {
		ctx  interface{}
		code string
	}{
		"not loaded":      {"ftp://contexts.invalid/a", "loading remote context failed"},
		"type mapping":    {m{"t": m{"@id": "https://example.org/t", "@type": 5}}, "invalid type mapping"},
		"term definition": {m{"t": 5}, "invalid term definition"},
		"vocab":           {m{"@vocab": 5}, "invalid vocab mapping"},
		"scoped context":  {m{"t": m{"@id": "https://example.org/t", "@context": m{"u": 5}}}, "invalid scoped context"},
	} {
		for call, run := range map[string]func(m) error{
			"CanonicalizeDocument": func(d m) error { _, err := processor.CanonicalizeDocument(d); return err },
			"ExpandJSONLD":         func(d m) error { _, err := processor.ExpandJSONLD(d); return err },
			"ToRDFNQuads":          func(d m) error { _, err := processor.ToRDFNQuads(d); return err },
		} {
			err := run(m{"@context": tc.ctx, "@id": "urn:x", "t": "v"})
			var released *ld.JsonLdError
			if !errors.As(err, &released) || string(released.Code) != tc.code {
				t.Errorf("%s, %s: err = %v, found %v, want code %q", name, call, err, released, tc.code)
			}
			// The type of the library that does the work now is found as well.
			var current *currentld.JsonLdError
			if name != "not loaded" && (!errors.As(err, &current) || string(current.Code) != tc.code) {
				t.Errorf("%s, %s: err = %v, found %v of pilacorp/json-gold, want code %q", name, call, err, current, tc.code)
			}
		}
	}
}

// Code that asserts Details to a string, prints the error it found, or compares
// with it goes on working. The values are v1.15.1's.
func TestJSONLDErrors_ReleasedDetails(t *testing.T) {
	type m = map[string]interface{}
	for name, tc := range map[string]struct {
		ctx     m
		details interface{}
		text    string
	}{
		"string": {m{"@vocab": 5}, "@vocab must be a string or null", "invalid vocab mapping: @vocab must be a string or null"},
		"object": {m{"@language": m{"a": "b"}}, m{"a": "b"}, "invalid default language: map[a:b]"},
	} {
		_, err := processor.CanonicalizeDocument(m{"@context": tc.ctx, "@id": "urn:x", "t": "v"})
		var found *ld.JsonLdError
		if !errors.As(err, &found) {
			t.Fatalf("%s: no released error in %v", name, err)
		}
		if !reflect.DeepEqual(found.Details, tc.details) || found.Error() != tc.text {
			t.Errorf("%s: Details = %#v, text %q; want %#v, %q", name, found.Details, found, tc.details, tc.text)
		}
		if !errors.Is(err, found) {
			t.Errorf("%s: errors.Is does not find the error errors.As returned", name)
		}
	}
}

// Details can repeat the sender's document, so its text is one bounded line. A
// string stays a string: a sender must not choose the type a caller asserts.
func TestJSONLDErrors_DetailsAreBounded(t *testing.T) {
	type m = map[string]interface{}
	for name, v := range map[string]string{"long": strings.Repeat("x", 1<<20), "line break": "a\nFORGED \x1b[31m"} {
		for where, tc := range map[string]struct {
			ctx      m
			isString bool
		}{
			"version":         {m{"@version": v}, true},
			"term definition": {m{"t": []interface{}{v}}, false},
		} {
			doc := m{"@context": tc.ctx, "@id": "urn:x", "t": "v"}
			_, canonErr := processor.CanonicalizeDocument(doc)
			_, losslessErr := processor.CanonicalizeDocumentLossless(doc)
			_, _, idMapErr := processor.CanonicalizeWithIdMap(doc)
			_, linesErr := processor.CanonicalizeNQuads(doc)
			_, bytesErr := processor.Canonicalize(doc)
			_, expandErr := processor.ExpandJSONLD(doc) // translates the error twice
			_, compactErr := processor.CompactJSONLD([]interface{}{m{"@id": "urn:x", "urn:p": []interface{}{m{"@value": "v"}}}}, tc.ctx)
			_, rdfErr := processor.ToRDFNQuads(doc)
			_, nquadsErr := processor.ToNQuads(doc)
			for call, err := range map[string]error{
				"CanonicalizeDocument":         canonErr,
				"CanonicalizeDocumentLossless": losslessErr,
				"CanonicalizeWithIdMap":        idMapErr,
				"CanonicalizeNQuads":           linesErr,
				"Canonicalize":                 bytesErr,
				"ExpandJSONLD":                 expandErr,
				"CompactJSONLD":                compactErr,
				"ToRDFNQuads":                  rdfErr,
				"ToNQuads":                     nquadsErr,
			} {
				var found *ld.JsonLdError
				if !errors.As(err, &found) {
					t.Fatalf("%s, %s, %s: no released error in %v", call, name, where, err)
				}
				if _, isString := found.Details.(string); isString != tc.isString {
					t.Errorf("%s, %s, %s: Details is a %T", call, name, where, found.Details)
				}
				if text := found.Error(); len(text) > 1100 || strings.ContainsAny(text, "\n\x1b") {
					t.Errorf("%s, %s, %s: text of %d bytes: %.80q", call, name, where, len(text), text)
				}
			}
			// ValidateContext refuses the object before the library reads it.
			err := processor.ValidateContext(tc.ctx, nil)
			if !errors.Is(err, processor.ErrUnknownContext) {
				t.Fatalf("ValidateContext, %s, %s: %.200v, want ErrUnknownContext", name, where, err)
			}
			if text := err.Error(); len(text) > 1100 || strings.ContainsAny(text, "\n\x1b") {
				t.Errorf("ValidateContext, %s, %s: text of %d bytes: %.80q", name, where, len(text), text)
			}
		}
	}
}

// JSON-LD 1.1 API gives an answer that is JSON and no context document a code of
// its own, apart from a load that failed. Both are ErrContextLoad.
func TestJSONLDErrors_AnswerWithoutContext(t *testing.T) {
	for answer, code := range map[string]ld.ErrorCode{
		`{"a":1}`:            ld.InvalidRemoteContext,
		`[]`:                 ld.InvalidRemoteContext,
		`null`:               ld.InvalidRemoteContext,
		`<html>`:             ld.LoadingRemoteContextFailed,
		`{"@context":{}`:     ld.LoadingRemoteContextFailed,
		`{"@context":{}} []`: ld.LoadingRemoteContextFailed,
	} {
		opts := processor.JSONLDOptions{ContextLoader: func(context.Context, string) ([]byte, error) { return []byte(answer), nil }}
		doc := map[string]interface{}{"@context": "https://contexts.invalid/a", "@id": "urn:x"}
		_, err := processor.CanonicalizeDocument(doc, opts)
		for call, err := range map[string]error{"CanonicalizeDocument": err, "ValidateContext": processor.ValidateContext(doc["@context"], nil, opts)} {
			var found *ld.JsonLdError
			if !errors.As(err, &found) || found.Code != code || !errors.Is(err, processor.ErrContextLoad) {
				t.Errorf("%s, answer %s: %v, found %v; want code %q and ErrContextLoad", call, answer, err, found, code)
				continue
			}
			if _, isError := found.Details.(error); !isError {
				t.Errorf("%s, answer %s: Details is a %T, want the error", call, answer, found.Details)
			}
		}
	}
}
