package ldproc

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	legacyld "github.com/piprate/json-gold/ld"
)

// loaderHost does not resolve, so a test that reaches the network fails.
const loaderHost = "https://contexts.invalid/"

// mapLoader answers from m and records what it was asked.
type mapLoader struct {
	m map[string]string

	mu    sync.Mutex
	asked []string
}

func (l *mapLoader) load(_ context.Context, url string) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked = append(l.asked, url)
	if body, ok := l.m[url]; ok {
		return []byte(body), nil
	}
	return nil, errors.New("connection refused by 10.0.0.7:5432")
}

// serve returns options whose loader answers each URL with body(url), or fails
// when that is empty.
func serve(body func(url string) string) JSONLDOptions {
	return JSONLDOptions{ContextLoader: func(_ context.Context, url string) ([]byte, error) {
		if b := body(url); b != "" {
			return []byte(b), nil
		}
		return nil, errors.New("not served")
	}}
}

func termContext(term string) string {
	return fmt.Sprintf(`{"@context":{%q:"https://example.org/%s"}}`, term, term)
}

func TestContextLoader_AnswersAnUnbundledURL(t *testing.T) {
	l := &mapLoader{m: map[string]string{loaderHost + "a": termContext("term")}}
	doc := docUsing(loaderHost+"a", "term")
	got, err := CanonicalizeDocument(doc, JSONLDOptions{ContextLoader: l.load})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "<https://example.org/term>") {
		t.Errorf("canonical form %q lacks the term the loader's context defines", got)
	}
}

// Every entry point that reads contexts takes the loader: each succeeds with
// it, and names the missing option without it.
func TestContextLoader_ReachesEveryEntryPoint(t *testing.T) {
	url := loaderHost + "a"
	doc := func() map[string]interface{} { return docUsing(url, "term") }
	// The compacted form checks need a context the SDK knows beside it.
	known := func() map[string]interface{} {
		d := doc()
		d["@context"] = []interface{}{"https://www.w3.org/ns/credentials/v2", url}
		return d
	}
	entries := map[string]func(o JSONLDOptions) error{
		"CanonicalizeDocument":         func(o JSONLDOptions) error { _, err := CanonicalizeDocument(doc(), o); return err },
		"CanonicalizeDocumentLossless": func(o JSONLDOptions) error { _, err := CanonicalizeDocumentLossless(doc(), o); return err },
		"Canonicalize":                 func(o JSONLDOptions) error { _, err := Canonicalize(doc(), o); return err },
		"CanonicalizeNQuads":           func(o JSONLDOptions) error { _, err := CanonicalizeNQuads(doc(), o); return err },
		"CanonicalizeWithIdMap":        func(o JSONLDOptions) error { _, _, err := CanonicalizeWithIdMap(doc(), o); return err },
		"ToNQuads":                     func(o JSONLDOptions) error { _, err := ToNQuads(doc(), o); return err },
		"ToRDFNQuads":                  func(o JSONLDOptions) error { _, err := ToRDFNQuads(doc(), o); return err },
		"ExpandJSONLD":                 func(o JSONLDOptions) error { _, err := ExpandJSONLD(doc(), o); return err },
		"CompactJSONLD": func(o JSONLDOptions) error {
			_, err := CompactJSONLD([]interface{}{map[string]interface{}{"@id": "urn:x", "https://example.org/term": []interface{}{map[string]interface{}{"@value": "v"}}}}, url, o)
			return err
		},
		"CompactedForms":             func(o JSONLDOptions) error { _, _, err := CompactedForms(known(), o); return err },
		"KnownForm":                  func(o JSONLDOptions) error { _, err := KnownForm(known(), o); return err },
		"UndefinedMembers":           func(o JSONLDOptions) error { _, err := UndefinedMembers(doc(), o); return err },
		"LegacyCanonicalizeDocument": func(o JSONLDOptions) error { _, err := LegacyCanonicalizeDocument(doc(), o); return err },
		"LegacyCanonicalize":         func(o JSONLDOptions) error { _, err := LegacyCanonicalize(doc(), o); return err },
		"LegacyCanonicalize, limited": func(o JSONLDOptions) error {
			o.MaxScopedContextUses = 10
			_, err := LegacyCanonicalize(doc(), o)
			return err
		},
		"ValidateContext": func(o JSONLDOptions) error { return ValidateContext(url, nil, o) },
	}
	for name, call := range entries {
		t.Run(name, func(t *testing.T) {
			l := &mapLoader{m: map[string]string{url: termContext("term")}}
			if err := call(JSONLDOptions{ContextLoader: l.load}); err != nil {
				t.Fatalf("with a loader: %v", err)
			}
			if len(l.asked) != 1 {
				t.Errorf("asked %q, want one call", l.asked)
			}
			err := call(JSONLDOptions{})
			if !errors.Is(err, ErrNoContextLoader) || !errors.Is(err, ErrContextLoad) {
				t.Fatalf("without a loader: err = %v, want ErrNoContextLoader and ErrContextLoad", err)
			}
			if NotWellFormed(err) {
				t.Error("the error blames the document")
			}
			for _, part := range []string{`"` + url + `"`, "WithContextLoader"} {
				if strings.Count(err.Error(), part) != 1 {
					t.Errorf("text %q holds %s %d times, want once", err, part, strings.Count(err.Error(), part))
				}
			}
		})
	}
}

// Whatever went wrong in the loader, the text is the same: a verifier can show
// it to the sender, who must not learn which addresses answer.
func TestContextLoader_OneTextForEveryFailure(t *testing.T) {
	cause := errors.New("connection refused by 10.0.0.7:5432")
	answers := map[string]ContextLoaderFunc{
		"failed": func(context.Context, string) ([]byte, error) { return nil, cause },
		"too large": func(context.Context, string) ([]byte, error) {
			return []byte(`{"@context":{}}` + strings.Repeat(" ", maxContextBytes)), nil
		},
		"not JSON": func(context.Context, string) ([]byte, error) { return []byte("<html>"), nil },
		"not an object": func(context.Context, string) ([]byte, error) {
			return []byte(`["https://www.w3.org/ns/credentials/v2"]`), nil
		},
		"null":           func(context.Context, string) ([]byte, error) { return []byte("null"), nil },
		"no @context":    func(context.Context, string) ([]byte, error) { return []byte(`{"status":"ok"}`), nil },
		"trailing data":  func(context.Context, string) ([]byte, error) { return []byte(`{"@context":{}} {}`), nil },
		"nothing at all": func(context.Context, string) ([]byte, error) { return nil, nil },
	}
	want := ""
	for name, load := range answers {
		_, err := Canonicalize(docUsing(loaderHost+"a", "term"), JSONLDOptions{ContextLoader: load})
		if !errors.Is(err, ErrContextLoad) || errors.Is(err, ErrNoContextLoader) || NotWellFormed(err) {
			t.Fatalf("%s: err = %v, want ErrContextLoad alone", name, err)
		}
		if want == "" {
			want = err.Error()
		}
		if err.Error() != want {
			t.Errorf("%s: text %q, want %q", name, err, want)
		}
		if name == "failed" && !errors.Is(err, cause) {
			t.Error("the cause is not on the chain")
		}
	}
	if strings.Contains(want, "10.0.0.7") {
		t.Errorf("the text tells what the loader met: %q", want)
	}
}

func TestContextLoader_NestedURLs(t *testing.T) {
	good := &mapLoader{m: map[string]string{
		loaderHost + "a": `{"@context":{"@version":1.1,"@import":"` + loaderHost + `b"}}`,
		loaderHost + "b": termContext("term"),
	}}
	if _, err := Canonicalize(docUsing(loaderHost+"a", "term"), JSONLDOptions{ContextLoader: good.load}); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(good.asked) != fmt.Sprint([]string{loaderHost + "a", loaderHost + "b"}) {
		t.Errorf("asked %q", good.asked)
	}

	for _, bad := range []string{"file:///etc/passwd", "ftp://example.org/x", "data:application/json,{}", "https:///no-host", "http:opaque"} {
		l := &mapLoader{m: map[string]string{loaderHost + "a": fmt.Sprintf(`{"@context":["%s"]}`, bad)}}
		_, err := Canonicalize(docUsing(loaderHost+"a", "term"), JSONLDOptions{ContextLoader: l.load})
		if !errors.Is(err, ErrContextScheme) || !errors.Is(err, ErrContextLoad) || len(l.asked) != 1 {
			t.Errorf("%s: err = %v, asked %q; want ErrContextScheme and only the first URL asked", bad, err, l.asked)
		}
	}

	evil := loaderHost + "x\nERROR forged log line " + strings.Repeat("y", 5000)
	l := &mapLoader{m: map[string]string{loaderHost + "a": fmt.Sprintf(`{"@context":[%q]}`, evil)}}
	_, err := Canonicalize(docUsing(loaderHost+"a", "term"), JSONLDOptions{ContextLoader: l.load})
	if err == nil || strings.Contains(err.Error(), "\n") || len(err.Error()) > 600 {
		t.Errorf("text of %d bytes: %.700q, want one short line", len(fmt.Sprint(err)), fmt.Sprint(err))
	}
}

// Pinned options answer each URL once, whatever the loader would say next.
func TestJSONLDOptions_PinnedAsksOnce(t *testing.T) {
	calls := 0
	o := JSONLDOptions{ContextLoader: func(_ context.Context, url string) ([]byte, error) {
		calls++
		if url == loaderHost+"gone" {
			return nil, errors.New("gone")
		}
		return []byte(termContext(fmt.Sprintf("term%d", calls))), nil
	}}
	pinned := o.Pinned()
	doc := docUsing(loaderHost+"a", "term1")
	for range 3 {
		if _, err := Canonicalize(doc, pinned); err != nil {
			t.Fatal(err)
		}
		// Options built from the pinned loader are a nested call's.
		if _, err := Canonicalize(doc, JSONLDOptions{ContextLoader: pinned.ContextLoader}.Pinned()); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Errorf("%d calls, want 1", calls)
	}
	var texts []string
	for _, opts := range []JSONLDOptions{pinned, {ContextLoader: pinned.ContextLoader}} {
		_, err := Canonicalize(docUsing(loaderHost+"gone", "x"), opts)
		texts = append(texts, fmt.Sprint(err))
	}
	if calls != 2 || texts[0] != texts[1] {
		t.Errorf("%d calls, texts %q; want the error remembered and unchanged in a nested call", calls, texts)
	}
	if _, err := Canonicalize(doc, o); err == nil {
		t.Error("o itself was pinned: a second use saw the first answer")
	}
	if (JSONLDOptions{}).Pinned().ContextLoader != nil {
		t.Error("no loader became a loader")
	}
}

func TestJSONLDOptions_UsedContexts(t *testing.T) {
	const v2, scoped = "https://www.w3.org/ns/credentials/v2", loaderHost + "scoped"
	l := &mapLoader{m: map[string]string{
		loaderHost + "a": `{"@context":{"@version":1.1,"term":{"@id":"https://example.org/term","@context":"` + scoped + `"}}}`,
		scoped:           termContext("inner"),
	}}
	o := JSONLDOptions{ContextLoader: l.load}.Pinned()
	if got := o.UsedContexts(); len(got) != 0 {
		t.Errorf("%d contexts used before any call", len(got))
	}
	doc := map[string]interface{}{"@context": []interface{}{v2, loaderHost + "a"}, "term": map[string]interface{}{"inner": "x"}}
	if _, err := Canonicalize(doc, o); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{v2: string(w3cCredentialV2Context), loaderHost + "a": l.m[loaderHost+"a"], scoped: l.m[scoped]}
	got := o.UsedContexts()
	if !maps.EqualFunc(got, want, func(a []byte, b string) bool { return string(a) == b }) {
		t.Errorf("UsedContexts = %v, want exactly %v, with their bytes", slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
	}
	if err := ValidateContext(loaderHost+"unanswered", nil, o); !errors.Is(err, ErrContextLoad) {
		t.Errorf("err = %v, want ErrContextLoad", err)
	}
	if _, ok := o.UsedContexts()[loaderHost+"unanswered"]; ok {
		t.Error("a context the loader did not answer is reported as used")
	}
	// The bundled bytes serve the whole process.
	for _, data := range got {
		clear(data)
	}
	if _, err := Canonicalize(doc, JSONLDOptions{ContextLoader: l.load}); err != nil {
		t.Errorf("after a write to what UsedContexts returned: %v", err)
	}
	if again := o.UsedContexts(); !maps.EqualFunc(again, want, func(a []byte, b string) bool { return string(a) == b }) {
		t.Error("a write to what UsedContexts returned changed the call's record")
	}
	if got := (JSONLDOptions{}).UsedContexts(); got != nil {
		t.Errorf("options that are not pinned report %d used contexts", len(got))
	}
}

func TestContextLoader_Bounds(t *testing.T) {
	small := []byte(termContext("term"))
	big := []byte(`{"@context":{}}` + strings.Repeat(" ", maxContextBytes-20))
	t.Run("calls", func(t *testing.T) {
		calls := 0
		o := JSONLDOptions{ContextLoader: func(context.Context, string) ([]byte, error) { calls++; return small, nil }}.Pinned()
		var err error
		for i := 0; i < 2000 && err == nil; i++ {
			err = ValidateContext(fmt.Sprintf("%s%d", loaderHost, i), nil, o)
		}
		if !errors.Is(err, ErrContextOverflow) || calls != 1024 {
			t.Errorf("err = %v after %d calls, want ErrContextOverflow after 1024", err, calls)
		}
		if err := ValidateContext(loaderHost+"0", nil, o); err != nil {
			t.Errorf("a remembered answer is refused: %v", err)
		}
	})
	t.Run("bytes", func(t *testing.T) {
		calls := 0
		o := JSONLDOptions{ContextLoader: func(context.Context, string) ([]byte, error) { calls++; return big, nil }}.Pinned()
		var err error
		for i := 0; i < 10 && err == nil; i++ {
			err = ValidateContext(fmt.Sprintf("%s%d", loaderHost, i), nil, o)
		}
		if !errors.Is(err, ErrContextOverflow) || calls != 5 {
			t.Errorf("err = %v after %d calls, want ErrContextOverflow once 4 MiB are passed", err, calls)
		}
		if err := ValidateContext(loaderHost+"other", nil, o); !errors.Is(err, ErrContextOverflow) || calls != 5 {
			t.Errorf("err = %v after %d calls, want no call past the bound", err, calls)
		}
	})
	t.Run("time", func(t *testing.T) {
		saved := contextLoadTime
		contextLoadTime = 60 * time.Millisecond
		t.Cleanup(func() { contextLoadTime = saved })
		o := JSONLDOptions{ContextLoader: func(ctx context.Context, url string) ([]byte, error) {
			if url == loaderHost+"slow" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return small, nil
		}}.Pinned()
		if err := ValidateContext(loaderHost+"a", nil, o); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * contextLoadTime) // work outside the loader does not count
		if err := ValidateContext(loaderHost+"b", nil, o); err != nil {
			t.Errorf("time spent outside the loader counted: %v", err)
		}
		if err := ValidateContext(loaderHost+"slow", nil, o); !errors.Is(err, ErrContextLoad) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want ErrContextLoad caused by the deadline", err)
		}
		if err := ValidateContext(loaderHost+"c", nil, o); !errors.Is(err, ErrContextOverflow) {
			t.Errorf("err = %v, want ErrContextOverflow once the time is used up", err)
		}
	})
	t.Run("a new call starts again", func(t *testing.T) {
		o := JSONLDOptions{ContextLoader: func(context.Context, string) ([]byte, error) { return small, nil }}
		for i := range 1100 {
			if err := ValidateContext(fmt.Sprintf("%s%d", loaderHost, i), nil, o); err != nil {
				t.Fatalf("call %d: %v", i, err)
			}
		}
	})
}

// A loader that panics is one that failed: no panic leaves the SDK, the document
// is not blamed for it, and the call's next step gets the same answer instead of
// waiting on a lock.
func TestContextLoader_APanicIsAFailedLoad(t *testing.T) {
	cause := errors.New("nil map at 10.0.0.7")
	calls := 0
	o := JSONLDOptions{ContextLoader: func(context.Context, string) ([]byte, error) {
		calls++
		panic(cause)
	}}.Pinned()
	done := make(chan []error, 1)
	go func() {
		_, err := Canonicalize(docUsing(loaderHost+"a", "term"), o)
		done <- []error{err, ValidateContext(loaderHost+"a", nil, o)}
	}()
	select {
	case errs := <-done:
		for _, err := range errs {
			if !errors.Is(err, ErrContextLoad) || !errors.Is(err, cause) || NotWellFormed(err) {
				t.Errorf("err = %v, want ErrContextLoad with the panic's error on its chain, and no verdict on the document", err)
			}
			if text := fmt.Sprint(err); !strings.Contains(text, loaderHost+"a") || strings.Contains(text, "10.0.0.7") {
				t.Errorf("text %q, want the URL and not what the loader met", text)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lock is still held")
	}
	if calls != 1 {
		t.Errorf("%d calls, want 1", calls)
	}
}

func TestValidateContext_Loader(t *testing.T) {
	const v2 = "https://www.w3.org/ns/credentials/v2"
	inline := map[string]interface{}{"x": "https://example.org/x"}
	l := &mapLoader{m: map[string]string{loaderHost + "a": termContext("term")}}
	o := JSONLDOptions{ContextLoader: l.load}
	if err := ValidateContext([]interface{}{loaderHost + "a", v2}, nil, o); err != nil {
		t.Errorf("a URL the loader answers is refused: %v", err)
	}
	if err := ValidateContext([]string{v2, loaderHost + "a"}, nil, o); err != nil {
		t.Errorf("a []string is refused: %v", err)
	}

	l.asked = nil
	for name, ctx := range map[string]interface{}{
		"inline object": []interface{}{v2, loaderHost + "a", inline},
		"null":          []interface{}{v2, loaderHost + "a", nil},
		"number":        []interface{}{v2, loaderHost + "a", 5},
	} {
		if err := ValidateContext(ctx, nil, o); !errors.Is(err, ErrUnknownContext) {
			t.Errorf("%s: err = %v, want ErrUnknownContext", name, err)
		}
	}
	whole := []interface{}{v2, loaderHost + "unknown", inline}
	if err := ValidateContext(whole, []interface{}{whole}, o); err != nil {
		t.Errorf("an approved value is refused: %v", err)
	}
	if len(l.asked) != 0 {
		t.Errorf("asked %q for contexts it cannot approve", l.asked)
	}

	err := ValidateContext([]interface{}{v2, loaderHost + "unknown"}, nil, o)
	if !errors.Is(err, ErrUnknownContext) || !errors.Is(err, ErrContextLoad) || errors.Is(err, ErrNoContextLoader) {
		t.Errorf("err = %v, want ErrUnknownContext and ErrContextLoad", err)
	}
	if err := ValidateContext(v2, nil, o, o); err == nil {
		t.Error("two options values are accepted")
	}
}

// errors.As with piprate's type finds a context that did not load, or went over
// a limit, with the code v1.15.1 returned for both, and the sentinel behind it.
func TestContextLoader_ErrorKeepsReleasedCode(t *testing.T) {
	self := loaderHost + "self"
	for name, tc := range map[string]struct {
		o        JSONLDOptions
		sentinel error
	}{
		"not loaded": {JSONLDOptions{ContextLoader: (&mapLoader{}).load}, ErrContextLoad},
		"overflow":   {serve(func(string) string { return `{"@context":"` + self + `"}` }), ErrContextOverflow},
	} {
		for form, run := range map[string]func() error{
			"current": func() error { _, err := CanonicalizeDocument(docUsing(self, "term"), tc.o); return err },
			"legacy":  func() error { _, err := LegacyCanonicalizeDocument(docUsing(self, "term"), tc.o); return err },
		} {
			err := run()
			var ldErr *legacyld.JsonLdError
			if !errors.As(err, &ldErr) || ldErr.Code != legacyld.LoadingRemoteContextFailed || !errors.Is(ldErr, tc.sentinel) {
				t.Errorf("%s, %s: err = %v, found %v", name, form, err, ldErr)
			}
			if !errors.Is(err, tc.sentinel) {
				t.Errorf("%s, %s: err = %v, want %v on the chain", name, form, err, tc.sentinel)
			}
		}
	}

	err := ValidateContext(self, nil, JSONLDOptions{ContextLoader: (&mapLoader{}).load})
	var ldErr *legacyld.JsonLdError
	if !errors.As(err, &ldErr) || ldErr.Code != legacyld.LoadingRemoteContextFailed || !errors.Is(err, ErrUnknownContext) {
		t.Errorf("ValidateContext: err = %v, found %v", err, ldErr)
	}
}

// One options value serves many goroutines at once, pinned or not.
func TestContextLoader_Concurrent(t *testing.T) {
	for name, o := range map[string]JSONLDOptions{
		"shared": serve(func(string) string { return termContext("term") }),
		"pinned": serve(func(string) string { return termContext("term") }).Pinned(),
	} {
		t.Run(name, func(t *testing.T) {
			var wg sync.WaitGroup
			for g := range 8 {
				wg.Go(func() {
					for i := range 20 {
						url := fmt.Sprintf("%s%d", loaderHost, i*(g%2+1))
						got, err := CanonicalizeDocument(docUsing(url, "term"), o)
						if err != nil || !strings.Contains(string(got), "https://example.org/term") {
							t.Errorf("got %q, %v", got, err)
							return
						}
					}
				})
			}
			wg.Wait()
		})
	}
}
