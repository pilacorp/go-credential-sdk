package ldproc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	legacyld "github.com/piprate/json-gold/ld"
)

// ContextLoaderFunc is documented at processor.ContextLoaderFunc, its public name.
type ContextLoaderFunc func(ctx context.Context, url string) ([]byte, error)

// Bounds on one loader over one call of the SDK. The document under
// verification names the URLs, and its contexts are read before its proof is
// checked, so all of these face an unauthenticated caller.
const (
	// maxContextBytes bounds one answer. It is far above any published context:
	// schema.org's, the largest in common use, is about 150 KB.
	maxContextBytes = 1 << 20
	// maxContextLoads bounds the URLs asked for.
	maxContextLoads = 1024
	// maxLoadedContextBytes bounds the answers taken together.
	maxLoadedContextBytes = 4 << 20
)

// contextLoadTime bounds the time spent inside the loader, all its calls taken
// together. It is a var so tests can shorten it.
var contextLoadTime = 30 * time.Second

// Failures of a @context load. ErrContextLoad is every context that did not
// load; ErrNoContextLoader and ErrContextScheme, both ErrContextLoad too, name
// a refusal made before any loader is asked. ErrContextOverflow is a bound of
// this package used up, and also marks json-gold's own limit on the remote
// contexts one @context value processes.
//
// The first and the last keep the type they were released with, piprate's, so
// code that tests for the fork's type must test for them too (notJudged).
var (
	ErrContextLoad     = legacyld.NewJsonLdError(legacyld.LoadingDocumentFailed, "context could not be loaded")
	ErrNoContextLoader = fmt.Errorf("%w: the SDK neither bundles nor fetches it; pass a loader that returns it (WithContextLoader)", error(ErrContextLoad))
	ErrContextScheme   = fmt.Errorf("%w: it is not an absolute http or https URL", error(ErrContextLoad))
	ErrContextOverflow = legacyld.NewJsonLdError(legacyld.ErrorCode("context overflow"), "the operation's context budget is used up")
)

// contextLoadError keeps the cause of a failed load off the text, which would
// tell the sender of a document what the loader met, and on the chain.
type contextLoadError struct{ cause error }

func (e *contextLoadError) Error() string   { return ErrContextLoad.Error() }
func (e *contextLoadError) Unwrap() []error { return []error{ErrContextLoad, e.cause} }

// contextError names the context err is about. The sender wrote the URL, so it
// is quoted and clipped here, once, for every text it appears in.
type contextError struct {
	url string
	err error
}

func (e *contextError) Error() string {
	return fmt.Sprintf("context %q: %v", errtext.Clip(e.url), e.err)
}
func (e *contextError) Unwrap() error { return e.err }

// contextSource answers the @context URLs of one call of the SDK. It asks the
// loader at most once for each URL, so every step of the call reads the same
// bytes, and holds the loader to the bounds above.
type contextSource struct {
	load ContextLoaderFunc // nil when the caller gave none

	// mu is held while the loader runs: a second step that needs the same URL
	// waits for its answer instead of asking again.
	mu      sync.Mutex
	asked   map[string]loadedContext
	bundled map[string][]byte // the bundled contexts this call read
	bytes   int
	spent   time.Duration
}

// loadedContext is what the loader answered for one URL.
type loadedContext struct {
	data []byte
	err  error
}

// get returns the document at rawURL, which the SDK does not bundle. Its error
// is a *contextError.
func (s *contextSource) get(ctx context.Context, rawURL string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.asked[rawURL]; ok {
		return a.data, a.err
	}
	if !isHTTPURL(rawURL) {
		return nil, &contextError{rawURL, ErrContextScheme}
	}
	if s.load == nil {
		return nil, &contextError{rawURL, ErrNoContextLoader}
	}
	if len(s.asked) >= maxContextLoads || s.bytes > maxLoadedContextBytes || s.spent >= contextLoadTime {
		return nil, &contextError{rawURL, ErrContextOverflow}
	}
	data, err := s.ask(ctx, rawURL)
	if s.bytes += len(data); err == nil && s.bytes > maxLoadedContextBytes {
		err = &contextError{rawURL, ErrContextOverflow}
	}
	if err != nil {
		data = nil
	}
	s.asked[rawURL] = loadedContext{data, err}
	return data, err
}

// ask calls the loader with the time left and checks that the answer is a
// context document.
func (s *contextSource) ask(ctx context.Context, rawURL string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, contextLoadTime-s.spent)
	defer cancel()
	start := time.Now()
	data, err := callLoader(ctx, s.load, rawURL)
	s.spent += time.Since(start)
	if err == nil {
		err = checkContextDocument(data)
	}
	if err == nil {
		return data, nil
	}
	// A loader of this package, handed down by an outer call, has already said
	// what is wrong with the URL.
	if named, ok := err.(*contextError); ok {
		return data, named
	}
	return data, &contextError{rawURL, &contextLoadError{err}}
}

// callLoader turns a panic of the loader into its error. Further out it would be
// taken for a fault of the document (finishJSONLD), or leave the SDK.
func callLoader(ctx context.Context, load ContextLoaderFunc, rawURL string) (data []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			cause, ok := r.(error)
			if !ok {
				cause = fmt.Errorf("%v", r)
			}
			data, err = nil, fmt.Errorf("the loader panicked: %w", cause)
		}
	}()
	return load(ctx, rawURL)
}

// errNoContext is an answer that is JSON and no context document. JSON-LD 1.1
// API gives it a code apart from a load that failed (asReleased).
var errNoContext = errors.New("the loader returned a document without @context")

// checkContextDocument refuses what is not a JSON object with a @context, such
// as a gateway's error page sent with status 200.
func checkContextDocument(data []byte) error {
	if len(data) > maxContextBytes {
		return fmt.Errorf("the loader returned %d bytes; the limit is %d", len(data), maxContextBytes)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		if json.Valid(data) { // an array or a string: JSON, but no object
			return errNoContext
		}
		return fmt.Errorf("the loader did not return a JSON object: %w", err)
	}
	if _, ok := doc["@context"]; !ok {
		return errNoContext
	}
	return nil
}

// useBundled records that the call read the bundled context at rawURL.
func (s *contextSource) useBundled(rawURL string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bundled[rawURL] = data
}

// used returns a copy of each context the call read, by URL: the bundled ones
// are shared by the whole process.
func (s *contextSource) used() map[string][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	used := make(map[string][]byte, len(s.bundled)+len(s.asked))
	for url, data := range s.bundled {
		used[url] = bytes.Clone(data)
	}
	for url, a := range s.asked {
		if a.err == nil {
			used[url] = bytes.Clone(a.data)
		}
	}
	return used
}

// isHTTPURL reports whether rawURL is an absolute http or https URL.
func isHTTPURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}
