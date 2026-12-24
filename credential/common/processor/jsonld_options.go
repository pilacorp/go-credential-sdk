package processor

import (
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/internal/legacyctx"
)

// JSONLDOptions is what the JSON-LD entry points of this package take besides
// the document: the limits on the work, and the loader of the contexts this
// SDK does not bundle. The zero value sets no limit and has no loader. A value
// can be reused and shared between goroutines; only what Pinned returns serves
// a single call.
type JSONLDOptions struct {
	JSONLDLimits

	// ContextLoader returns the contexts this SDK does not bundle. Without it a
	// document that names one is refused with ErrNoContextLoader.
	ContextLoader ContextLoaderFunc

	// legacyContextSpellings serves the @context URLs SDK v1.15.1 and earlier
	// bundled under other spellings (legacyContextURLs) from the bundled
	// copies, and counts them as bundled in ValidateContext. Only
	// LegacyContextSpellings sets it.
	legacyContextSpellings bool

	// contexts holds what this call has loaded so far. Only Pinned sets it.
	contexts *contextSource
}

// Pinned returns o for one call that reads the same document more than once:
// the loader is asked at most once for each URL, so every step sees the same
// bytes, and the bounds on the loader count over the whole call. Its
// ContextLoader answers from the same record, for the calls the caller makes
// in turn, and stays nil when o has none.
//
// The value serves one call and then goes: kept, it would hold old answers and
// a spent bound. Pinning a pinned value returns it unchanged.
func (o JSONLDOptions) Pinned() JSONLDOptions {
	if o.contexts != nil {
		return o
	}
	o.contexts = &contextSource{
		load:    o.ContextLoader,
		asked:   make(map[string]loadedContext),
		bundled: make(map[string][]byte),
	}
	if o.ContextLoader != nil {
		o.ContextLoader = o.contexts.get
	}
	return o
}

// UsedContexts returns, by URL, a copy of every context that the calls given o,
// a pinned value, have loaded, bundled contexts and those another context names
// included.
func (o JSONLDOptions) UsedContexts() map[string][]byte {
	if o.contexts == nil {
		return nil
	}
	return o.contexts.used()
}

// LegacyContextSpellings returns o with the @context spellings SDK v1.15.1
// and earlier bundled, and this SDK does not (credentials/v2.jsonld and
// credentials/examples/v2.jsonld), served offline as the contexts they name
// and counted as bundled by ValidateContext. w3.org does not serve those
// URLs, so without it a document that names one does not verify.
//
// Its argument is a token only this module can make (legacyctx.New); with
// any other, a zero one included, it returns o unchanged. So only
// vc.WithLegacyDocuments and vp.WithLegacyDocuments turn the spellings on.
// It is removed with those options in a later minor release.
func (o JSONLDOptions) LegacyContextSpellings(t legacyctx.Token) JSONLDOptions {
	if t.Valid() {
		o.legacyContextSpellings = true
	}
	return o
}

// PinOptions returns the optional options argument of a function, pinned for
// that call. More than one is refused rather than dropped.
func PinOptions(options ...JSONLDOptions) (JSONLDOptions, error) {
	switch len(options) {
	case 0:
		return JSONLDOptions{}.Pinned(), nil
	case 1:
		return options[0].Pinned(), nil
	}
	return JSONLDOptions{}, fmt.Errorf("processor: pass at most one JSONLDOptions, got %d", len(options))
}

// optionsFor is PinOptions for an entry point of this package, which also
// checks input against MaxValues.
func optionsFor(input interface{}, options []JSONLDOptions) (JSONLDOptions, error) {
	o, err := PinOptions(options...)
	if err != nil {
		return o, err
	}
	return o, checkValues(input, o.JSONLDLimits)
}
