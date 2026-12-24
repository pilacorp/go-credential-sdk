package vp

import (
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcknown"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// WithContextLoader gives the SDK the @context documents it does not bundle,
// as vc.WithContextLoader does for a credential; its godoc says what the loader
// decides, what it must hold to and what one call takes from it.
//
// It serves the presentation, the credentials it carries, whose contexts are
// read for the presentation's own proof too, and their status lists. A loader given
// through WithVCValidation(vc.WithContextLoader(...)) replaces it for the
// carried credentials' own checks only, and is asked for a URL at most once for
// all of them, with bounds of its own.
//
// Every call takes it. A presentation keeps the loader it was built or parsed
// with for its later calls; one given to a later call is used for that call
// instead, and WithContextLoader(nil) means none.
func WithContextLoader(load processor.ContextLoaderFunc) PresentationOpt {
	return func(p *presentationOptions) {
		p.contextLoader = load
	}
}

// keptLoader is the context loader a presentation was built or parsed with, for
// the calls made on it afterwards. It holds the caller's loader, never a pinned
// one, whose answers and bounds serve a single call.
type keptLoader struct{ load processor.ContextLoaderFunc }

// with returns opts after the kept loader, so one the caller passes wins.
func (k keptLoader) with(opts []PresentationOpt) []PresentationOpt {
	return append([]PresentationOpt{WithContextLoader(k.load)}, opts...)
}

// jsonld is what a call that takes no options gives the JSON-LD entry points.
func (k keptLoader) jsonld() processor.JSONLDOptions {
	return processor.JSONLDOptions{ContextLoader: k.load}
}

// pinJSONLD returns what the JSON-LD entry points take from the options, pinned
// for this call, and leaves the pinned loader in p, so that the credentials the
// call checks are read with the same answers and bounds.
func (p *presentationOptions) pinJSONLD() processor.JSONLDOptions {
	o := processor.JSONLDOptions{JSONLDLimits: p.jsonldLimits, ContextLoader: p.contextLoader}.Pinned()
	p.contextLoader = o.ContextLoader
	return o
}

// pinToSign is pinJSONLD for a build, sign or attach call: the document is the
// caller's own, so the verifier's limits do not apply.
func (p *presentationOptions) pinToSign() processor.JSONLDOptions {
	p.jsonldLimits = processor.JSONLDLimits{}
	return p.pinJSONLD()
}

// handDown returns opts with the loader pinned in jsonld last, for the
// executeOptions of a call that has already read contexts.
func handDown(opts []PresentationOpt, jsonld processor.JSONLDOptions) []PresentationOpt {
	return append(opts[:len(opts):len(opts)], WithContextLoader(jsonld.ContextLoader))
}

// pinCarriedLoader adds to vcOpts, which hold the caller's WithVCValidation
// options, the loader those set, pinned once for every carried credential.
func pinCarriedLoader(vcOpts, callers []vc.CredentialOpt) []vc.CredentialOpt {
	load := vcknown.Loader(callers)
	if load == nil {
		return vcOpts
	}
	return append(vcOpts, vc.WithContextLoader(processor.JSONLDOptions{ContextLoader: load}.Pinned().ContextLoader))
}
