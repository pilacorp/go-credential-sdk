package vc

import (
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// WithContextLoader gives the SDK the @context documents it does not bundle.
// The SDK never fetches one itself: without a loader, or when the loader
// returns an error, a call that needs such a context fails with an error that
// wraps processor.ErrContextLoad and names the URL. The bundled contexts never
// reach the loader.
//
// Every call takes it: build, parse, sign, attach and Verify. A credential
// keeps the loader it was built or parsed with, for Hash, GetSigningInput,
// Derive, Present and every later call; one given to a later call is used for
// that call instead, and WithContextLoader(nil) means none. One call asks for a
// URL at most once, makes at most 1024 calls to the loader, takes at most 4 MiB
// from it and gives it 30 seconds in all.
//
// A URL the loader answers is approved at Verify (VC Data Integrity 1.0 §4.6),
// in any combination with the bundled contexts. An inline context does not
// reach the loader and still needs WithKnownContexts. So the loader decides
// what the verifier trusts:
//   - Return only content you approved: a local copy, or bytes checked against
//     a pinned hash, with any content coding removed (RFC 9110 §8.4).
//   - A loader that answers every URL approves every context: whoever holds a
//     credential can then change what its terms mean, and the proof still
//     holds. It also reaches whatever address the sender names (SSRF).
//   - A holder can respell, reorder, replace or drop a context, so
//     relatedResource does not replace pinning, and a name that is absent is
//     not a claim that is absent.
//   - Approved contexts must not give one term two meanings; when they do, read
//     its value by IRI.
//   - A loader given to a build or a parse approves contexts at a later Verify
//     too. When it answers more than you approve, pass Verify another one, or
//     nil.
//   - The holder of a vc+sd-jwt or of a derived ecdsa-sd-2023 credential can
//     leave relatedResource out, unless the issuer kept it always disclosed.
//   - Set WithJSONLDLimits' MaxScopedContextUses when senders are unknown: one
//     context used on many nodes costs CPU before the signature is judged.
//
// The loader gets an absolute http or https URL. It should honour ctx and stop
// reading at 1 MiB, the most the SDK takes for one context. It may be called
// from several goroutines, and the bytes it returned must not change
// afterwards. The hash of a credential changes when the content does. A
// relative URL inside a context is resolved against the URL asked for, not
// against the target of a redirect the loader followed, where JSON-LD 1.1 API
// §9.4.1 step 3 uses the latter.
func WithContextLoader(load processor.ContextLoaderFunc) CredentialOpt {
	return func(c *credentialOptions) {
		c.contextLoader = load
	}
}

// keptLoader is the context loader a credential was built or parsed with, for
// the calls made on it afterwards. It holds the caller's loader, never a pinned
// one, whose answers and bounds serve a single call.
type keptLoader struct{ load processor.ContextLoaderFunc }

// with returns opts after the kept loader, so one the caller passes wins.
func (k keptLoader) with(opts []CredentialOpt) []CredentialOpt {
	return append([]CredentialOpt{WithContextLoader(k.load)}, opts...)
}

// jsonld is what a call that takes no options gives the JSON-LD entry points.
func (k keptLoader) jsonld() processor.JSONLDOptions {
	return processor.JSONLDOptions{ContextLoader: k.load}
}

// pinJSONLD returns what the JSON-LD entry points take from the options, pinned
// for this call, and leaves the pinned loader in c, so that the status lists
// the call checks are read with the same answers and bounds.
func (c *credentialOptions) pinJSONLD() processor.JSONLDOptions {
	o := processor.JSONLDOptions{JSONLDLimits: c.jsonldLimits, ContextLoader: c.contextLoader}.Pinned()
	c.contextLoader = o.ContextLoader
	return o
}

// pinToSign is pinJSONLD for a build, sign or attach call: the document is the
// caller's own, so the verifier's limits do not apply.
func (c *credentialOptions) pinToSign() processor.JSONLDOptions {
	c.jsonldLimits = processor.JSONLDLimits{}
	return c.pinJSONLD()
}

// readOptions applies opts alone. getOptions also builds the resolver, which a
// caller that reads one field has no use for. checkOptions of vc or vp has
// refused a nil one before.
func readOptions(opts []CredentialOpt) credentialOptions {
	var c credentialOptions
	for _, opt := range opts {
		opt(&c)
	}
	return c
}
