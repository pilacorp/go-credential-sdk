package processor

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pilacorp/json-gold/ld"
)

func docUsing(contextURL, term string) map[string]interface{} {
	return map[string]interface{}{
		"@context": contextURL,
		"@id":      "https://example.org/subject",
		term:       "value",
	}
}

// piprate/json-gold does not stop at a context that names itself, and the stack
// overflow that follows ends the process past any recover; the budget's count
// of loads is what stops it. pilacorp/json-gold stops by itself.
func TestCanonicalize_ContextIncludingItself(t *testing.T) {
	const url = loaderHost + "self"
	o := serve(func(string) string { return `{"@context":"` + url + `"}` })
	doc := docUsing(url, "term")
	for name, call := range map[string]func() error{
		"CanonicalizeDocument":       func() error { _, err := CanonicalizeDocument(doc, o); return err },
		"Canonicalize":               func() error { _, err := Canonicalize(doc, o); return err },
		"ToNQuads":                   func() error { _, err := ToNQuads(doc, o); return err },
		"LegacyCanonicalizeDocument": func() error { _, err := LegacyCanonicalizeDocument(doc, o); return err },
		"LegacyCanonicalize":         func() error { _, err := LegacyCanonicalize(doc, o); return err },
	} {
		if err := call(); !errors.Is(err, ErrContextOverflow) {
			t.Errorf("%s: err = %v, want ErrContextOverflow", name, err)
		}
	}
	// When json-gold's own limit stops it, errors.As finds json-gold's error,
	// which names the context, not the sentinel.
	_, err := Canonicalize(doc, o)
	var ldErr *ld.JsonLdError
	if !errors.As(err, &ldErr) || ldErr == ErrContextOverflow || !strings.Contains(ldErr.Error(), url) {
		t.Fatalf("errors.As gave %v", ldErr)
	}
}

func TestMarkContextOverflow_FindsTheLimitInAJoinedError(t *testing.T) {
	var limit error = ld.NewJsonLdError(ld.ContextOverflow, "https://example.org/ctx")
	var limit10 error = ld.NewJsonLdError(ld.RecursiveContextInclusion, "x")
	for name, err := range map[string]error{
		"join":        errors.Join(errors.New("other"), limit),
		"two %w":      fmt.Errorf("%w; %w", errors.New("other"), limit),
		"json-ld 1.0": fmt.Errorf("expand: %w", limit10),
	} {
		if got := markContextOverflow(err); !errors.Is(got, ErrContextOverflow) {
			t.Errorf("%s: not marked: %v", name, got)
		}
	}
	if got := markContextOverflow(errors.New("other")); errors.Is(got, ErrContextOverflow) {
		t.Errorf("an unrelated error was marked")
	}
}

// One json-gold run may parse maxContextBytesPerOperation and no more, across
// all the contexts it loads. Bundled contexts count.
func TestContextBudget_BytesPerOperation(t *testing.T) {
	const bundled = "https://www.w3.org/ns/credentials/v2"
	o := serve(func(string) string { return termContext("term") })
	for name, tc := range map[string]struct {
		url  string
		size int
	}{
		"loaded":  {loaderHost + "a", len(termContext("term"))},
		"bundled": {bundled, len(wellKnownContexts[bundled])},
	} {
		t.Run(name, func(t *testing.T) {
			budget := newContextBudget(o)
			budget.bytes = maxContextBytesPerOperation - tc.size
			if _, err := budget.LoadDocument(tc.url); err != nil {
				t.Fatalf("at the limit: %v", err)
			}
			budget = newContextBudget(o)
			budget.bytes = maxContextBytesPerOperation - tc.size + 1
			if _, err := budget.LoadDocument(tc.url); !errors.Is(err, ErrContextOverflow) {
				t.Fatalf("one past the limit: %v", err)
			}
		})
	}
}

// json-gold stops a context that includes itself (JSON-LD 1.1 §4.1.2 step
// 5.2.3) and loads it once per operation, so a large one costs its bytes once.
func TestCanonicalize_ContextIncludingItselfIsLoadedOnce(t *testing.T) {
	const url, pad = loaderHost + "self", 64 << 10
	o := serve(func(string) string { return fmt.Sprintf(`{"@context":[%q%s]}`, url, strings.Repeat(",{}", pad/3)) })
	budget := newContextBudget(o)
	opts := sdOptions(o)
	opts.DocumentLoader = budget
	_, err := ld.NewJsonLdProcessor().Expand(docUsing(url, "term"), opts)
	var ldErr *ld.JsonLdError
	if !errors.As(err, &ldErr) || ldErr.Code != ld.ContextOverflow {
		t.Fatalf("got %v, want json-gold's context overflow", err)
	}
	if budget.loads != 1 {
		t.Fatalf("%d loads, want 1", budget.loads)
	}
}

// json-gold can change a context it is given; the next run must not see it.
func TestContextBudget_DecodesACopyPerLoad(t *testing.T) {
	o := serve(func(string) string { return termContext("term") }).Pinned()
	for _, url := range []string{loaderHost + "a", "https://www.w3.org/ns/credentials/v2"} {
		for range 2 {
			doc, err := newContextBudget(o).LoadDocument(url)
			if err != nil {
				t.Fatal(err)
			}
			if doc.Document.(map[string]interface{})["@context"] == "changed" {
				t.Fatalf("%s: a change by one run reached the next", url)
			}
			doc.Document.(map[string]interface{})["@context"] = "changed"
		}
	}
}

// A context URL ld.Resolve cannot parse once dereferenced nil and panicked;
// now it is refused as a context that cannot be loaded.
func TestToNQuads_RefusesUnparsableContextURL(t *testing.T) {
	doc := map[string]interface{}{
		"@context": []interface{}{map[string]interface{}{"@base": "http://example.org/", "p": "https://example.org/p"}, "%zz"},
		"@id":      "urn:x",
		"p":        "v",
	}
	if _, err := ToNQuads(doc); err == nil || NotWellFormed(err) {
		t.Fatalf("got %v, want a context load failure", err)
	}
}

// panickingJSONValue panics when json-gold reads it as JSON.
type panickingJSONValue struct{}

func (panickingJSONValue) MarshalJSON() ([]byte, error) { panic("boom") }

// A panic inside json-gold must come back as an error, not crash the caller.
func TestCanonicalize_RecoversFromPanic(t *testing.T) {
	doc := map[string]interface{}{
		"@context": map[string]interface{}{"p": "https://example.org/p"},
		"@id":      "urn:x",
		"p":        panickingJSONValue{},
	}
	if _, err := Canonicalize(doc); err == nil || !strings.Contains(err.Error(), "malformed JSON-LD input") {
		t.Fatalf("got %v, want the recovered panic", err)
	}
}

// w3.org answers 404 for these spellings, so serving them from the bundle
// would let the SDK load, offline, a document no other processor can.
func TestBundledContexts_RefuseUnpublishedSpellings(t *testing.T) {
	for _, url := range []string{
		"https://www.w3.org/ns/credentials/v2.jsonld",
		"https://www.w3.org/ns/credentials/examples/v2.jsonld",
		"https://www.w3.org/ns/credentials/undefined-terms/v2.jsonld",
	} {
		if _, err := newContextBudget(JSONLDOptions{}).LoadDocument(url); !errors.Is(err, ErrNoContextLoader) {
			t.Errorf("%s: err = %v, want ErrNoContextLoader", url, err)
		}
	}
}
