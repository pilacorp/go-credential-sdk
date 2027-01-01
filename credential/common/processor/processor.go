// Package processor is the JSON-LD API of this SDK: expansion, compaction,
// RDFC-1.0 canonicalization, the context check of VC Data Integrity 1.0 §4.6 and
// the bounds on that work. The implementation is internal/ldproc, which also
// holds what only the SDK itself calls.
package processor

import (
	"errors"

	"github.com/piprate/json-gold/ld"

	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
)

// ContextLoaderFunc returns the document a @context URL names, as published,
// for a URL this SDK does not bundle. The SDK fetches nothing itself.
// vc.WithContextLoader says what an application must hold to when it writes one.
type ContextLoaderFunc = ldproc.ContextLoaderFunc

// JSONLDLimits bounds the JSON-LD work a document can cause when it is
// verified. A zero or negative field sets no limit, and the zero value
// changes nothing. The processor functions that take it enforce every field,
// MaxValues and MaxPathBytes on their input before json-gold runs and
// MaxScopedContextUses through json-gold, except CompactJSONLD, whose expanded
// input MaxValues and MaxPathBytes do not measure. The old canonical forms
// vc.LegacyHash and WithLegacyDocuments read run piprate/json-gold, whose time
// grows with the square of the values one property holds, so they also refuse
// more than 10,000 values whatever MaxValues says (ErrLegacyTooManyValues).
//
// The SDK sets no default: only a consumer knows the largest credential it
// issues, and a limit below that would stop its own credentials verifying. A
// consumer that verifies documents from untrusted callers sets every field
// from that credential, with headroom. For a token, or a document with
// JwtProof2020 proofs only, the limits alone do not bound the work: check its
// contexts before Verify as well, as described below.
//
// MaxValues is the number of JSON values the document may hold: every object
// member and every array element at any depth, inline @context bodies included.
// It is checked on the JSON before json-gold runs.
//
// MaxPathBytes is how many bytes the paths of all values may take together,
// with one byte more for each value. The path of a value is the names of the
// members it is in, from the top, and the ids of the objects around it, with
// the ids under "@nest" counted for the object that holds "@nest". A member
// named "id" or "@id" is an id, and so is one under another name a context
// gives "@id", wherever in the document it stands; the same holds for
// "@nest". It is checked where MaxValues is, and again when a loader's
// context brings such a name, which CheckJSONLDLimits, having no loader, does
// not see. Of what a context adds to a value, the @type, @language and @index
// are counted that a @context written in the document gives a term, each time
// a member of that name outside a @context is on the path, the longest where
// the term is defined more than once, and with them those of the property
// that @index names. Nothing else a context adds is counted: a verifier
// bounds that through the contexts it approves. Verify refuses any other
// context in a document with a proof over its RDF. In a token, one a
// presentation carries included, or a document with JwtProof2020 proofs only,
// it does not: check every context of such a document with ValidateContext
// before Verify.
//
// MaxScopedContextUses is how many times one json-gold operation may apply a
// term's scoped context or a node's own @context. One verification runs a few
// operations, and each may reach the limit. On the old canonical forms a set
// limit also needs every scoped context the document's @context defines to load,
// used or not.
type JSONLDLimits = ldproc.JSONLDLimits

// JSONLDOptions is what the JSON-LD entry points of this package take besides
// the document: the limits on the work, and the loader of the contexts this
// SDK does not bundle. The zero value sets no limit and has no loader. A value
// can be reused and shared between goroutines; only what Pinned returns serves
// a single call.
//
// It holds JSONLDLimits, embedded, and ContextLoader, a ContextLoaderFunc:
// without one, a document that names a context this SDK does not bundle is
// refused with ErrNoContextLoader. Pinned returns the options for one call that
// reads the same document more than once: the loader is asked at most once for
// each URL. UsedContexts returns, by URL, a copy of every context the calls
// given a pinned value loaded.
type JSONLDOptions = ldproc.JSONLDOptions

// ProcessorOpt represents an option for JSON-LD processing.
//
// Deprecated: no function in this package takes a ProcessorOpt, so these
// options have no effect. They will be removed.
type ProcessorOpt = ldproc.ProcessorOpt

// ProcessorOptions holds configuration for JSON-LD processing.
//
// It holds SchemaLoader, a *CredentialSchemaLoader.
//
// Deprecated: nothing reads it; see ProcessorOpt.
type ProcessorOptions = ldproc.ProcessorOptions

// CredentialSchemaLoader loads and validates credential schemas for verifiable credentials.
// It holds Schema, the JSON schema as a string. LoadJSON returns it decoded, and
// JsonSource returns it to gojsonschema.
type CredentialSchemaLoader = ldproc.CredentialSchemaLoader

// ErrBlankNodeWork is a dataset refused for the search it would take.
var ErrBlankNodeWork = ldproc.ErrBlankNodeWork

// ErrNotCompactedForm signals that a verified document's JSON does not say, for
// a property the SDK reads by name, what its signed JSON-LD meaning says: it is
// written in an equivalent form (an alias, a full IRI, @nest) that the proof
// accepts but that hides or changes the property for a reader.
// Or what is signed gives one object values the SDK cannot tell apart, or more objects
// than the JSON shows in their place.
var ErrNotCompactedForm = ldproc.ErrNotCompactedForm

// Failures of a @context load. ErrContextLoad is every context that did not
// load; ErrNoContextLoader and ErrContextScheme, both ErrContextLoad too, name
// a refusal made before any loader is asked. ErrContextOverflow is a bound of
// this package used up, and also marks json-gold's own limit on the remote
// contexts one @context value processes.
//
// ErrContextLoad and ErrContextOverflow are *ld.JsonLdError values of
// github.com/piprate/json-gold. errors.As finds every JSON-LD error a call
// returns in that type. For either of these two its Code is
// ld.LoadingRemoteContextFailed, or ld.InvalidRemoteContext when the URL
// answered without a context, and its Details is the whole error; errors.Is
// tells the two apart. For a fault of the document Details is mostly a string.
var (
	ErrContextLoad     = ldproc.ErrContextLoad
	ErrNoContextLoader = ldproc.ErrNoContextLoader
	ErrContextScheme   = ldproc.ErrContextScheme
	ErrContextOverflow = ldproc.ErrContextOverflow
)

// Refusals of the HTTP client that fetched contexts up to v1.15.1.
//
// Deprecated: no call returns them, since this SDK fetches no context. They
// will be removed. ErrContextLoad is every context that did not load.
var (
	ErrContextAddress  = errors.New("context address is not public")
	ErrContextRequests = errors.New("context fetch made too many requests")
)

// ErrUnknownContext signals that a document whose proof is over its RDF names
// a @context the verifier has not approved (VC Data Integrity 1.0 §4.6).
var ErrUnknownContext = ldproc.ErrUnknownContext

// ErrEmptyContext is the ErrUnknownContext of a document with no @context, or
// of a @context that is null or an empty array: approving a value does not
// help, there is no context to approve. A credential with no @context at its
// root fails the data model check of vc Verify first.
var ErrEmptyContext = ldproc.ErrEmptyContext

// ErrInvalidContextEntry is the ErrUnknownContext of a @context, not
// approved, with an entry that is a number, a boolean or an array. At a node
// such an entry is never a context (JSON-LD 1.1 §9.16, @context), so
// approving it would not help: the document fails canonicalization. Inside a
// @json value, which no processor reads, approving it does help.
var ErrInvalidContextEntry = ldproc.ErrInvalidContextEntry

// Refusals of what a document's contexts define, ahead of json-gold.
var (
	ErrTooManyContextTerms = ldproc.ErrTooManyContextTerms
	ErrContextTermTooLong  = ldproc.ErrContextTermTooLong
)

// ErrTooManyValues is returned when the document holds more values than
// JSONLDLimits.MaxValues.
var ErrTooManyValues = ldproc.ErrTooManyValues

// ErrPathsTooLong is returned when the paths of the document's values take more
// bytes together than JSONLDLimits.MaxPathBytes.
var ErrPathsTooLong = ldproc.ErrPathsTooLong

// ErrTooManyScopedContextUses is returned when a JSON-LD operation would apply
// scoped contexts more times than JSONLDLimits.MaxScopedContextUses.
var ErrTooManyScopedContextUses = ldproc.ErrTooManyScopedContextUses

// ErrLegacyTooManyValues is returned when a document holds more than the 10,000
// values the old canonical forms take (vc.LegacyHash, WithLegacyDocuments). It is not ErrTooManyValues: the caller's limits did
// not refuse the document, and the standard form may still take it.
var ErrLegacyTooManyValues = ldproc.ErrLegacyTooManyValues

// CanonicalizeWithIdMap canonicalizes a JSON-LD document with URDNA2015 and
// returns the canonical N-Quads (each ending in "\n") plus a map from each
// input blank-node label to its canonical label, e.g. "_:b0" -> "_:c14n0".
//
// options, when given, bounds the work and loads contexts (JSONLDOptions).
func CanonicalizeWithIdMap(doc map[string]interface{}, options ...JSONLDOptions) ([]string, map[string]string, error) {
	return ldproc.CanonicalizeWithIdMap(doc, options...)
}

// Canonicalize returns doc's canonical N-Quads as a single byte string.
// Unlike CanonicalizeDocument it keeps JSON number types (xsd:integer /
// xsd:double instead of xsd:string), so a signature over the result commits to
// them, and it fails on undefined terms instead of silently returning nothing.
// Both Data Integrity cryptosuites (ecdsa-rdfc-2019 and ecdsa-sd-2023) hash
// their documents and proof configurations through here.
//
// options, when given, bounds the JSON-LD work, as for CanonicalizeNQuads.
func Canonicalize(doc map[string]interface{}, options ...JSONLDOptions) ([]byte, error) {
	return ldproc.Canonicalize(doc, options...)
}

// CanonicalizeNQuads is CanonicalizeWithIdMap without the blank-node map: the
// same RDFC-1.0 N-Quads, one per element, each ending in "\n". options, when
// given, bounds the work (JSONLDOptions).
func CanonicalizeNQuads(doc map[string]interface{}, options ...JSONLDOptions) ([]string, error) {
	return ldproc.CanonicalizeNQuads(doc, options...)
}

// CanonicalizeNQuadsWithIdMap canonicalizes an N-Quads dataset (the form used
// by the selective-disclosure label-replacement step), as ToRDFNQuads writes it:
// one statement per line, single spaces, each line ending in "\n". Other spacing,
// blank lines and a last line without "\n", which v1.15.1 read, are refused.
// v1.15.1 returned a *ld.JsonLdError for a line it could not read; this error is
// of another type.
func CanonicalizeNQuadsWithIdMap(lines []string) ([]string, map[string]string, error) {
	return ldproc.CanonicalizeNQuadsWithIdMap(lines)
}

// ExpandJSONLD expands a compact JSON-LD document. options, when given, bounds
// the work (JSONLDOptions).
func ExpandJSONLD(doc map[string]interface{}, options ...JSONLDOptions) ([]interface{}, error) {
	return ldproc.ExpandJSONLD(doc, options...)
}

// CompactJSONLD compacts an expanded JSON-LD document against ctx. Inline
// contexts in ctx and in the input are held to the term limits of the other
// entries. options, when given, bounds its scoped contexts
// (MaxScopedContextUses). MaxValues and MaxPathBytes are not checked here: they
// measure a compact document, and the expanded input of one holds more values
// and longer names; it was bounded when expanded.
func CompactJSONLD(expanded []interface{}, ctx interface{}, options ...JSONLDOptions) (map[string]interface{}, error) {
	return ldproc.CompactJSONLD(expanded, ctx, options...)
}

// ToRDFNQuads converts a JSON-LD document to N-Quads (each ending in "\n"),
// in toRDF order (not canonicalized).
//
// options, when given, bounds the work and loads contexts (JSONLDOptions).
func ToRDFNQuads(doc interface{}, options ...JSONLDOptions) ([]string, error) {
	return ldproc.ToRDFNQuads(doc, options...)
}

// ValidateContext is the context validation of VC Data Integrity 1.0 §4.6,
// without recompaction, for a document whose proof is over its RDF: such a
// proof does not cover @context, so whoever holds the document can rewrite it
// and change what each name means while the proof still holds.
//
// The @context ctx passes when it is equal, as JSON, to one of approved, the
// @context values the application knows, or when every entry is a URL that this
// SDK bundles or that the ContextLoader of options answers. Such a loader is
// the list of the contexts the application approves (§2.4.1), and they pass in
// any combination with the bundled ones. A loader that answers every URL
// approves every context: whoever holds the document can then name one of
// their own, and the proof still holds. An inline context passes only as part
// of an approved value. Anything else is refused with ErrUnknownContext.
//
// No @context is ErrEmptyContext, and a @context not approved with an entry
// that is a number, a boolean or an array is ErrInvalidContextEntry, both
// ErrUnknownContext too. A URL that is not bundled is also ErrContextLoad or
// ErrContextOverflow when the loader does not answer it, and
// ErrNoContextLoader when there is none. Approval is judged before the type of
// the entries: an approved value passes whatever they are. An empty @context
// (null or []) is refused before approval, inside a @json value too: approving
// one would approve a context reset wherever it stands. A @context built in Go
// ([]string, typed maps) is judged as the JSON it encodes to.
//
// It judges one @context. vc Verify, vp Verify and the status list check run
// it on every @context of a document before they check its proof, in proofs,
// carried credentials and @json values too. An approved @context in the
// document's own body, outside its root proof and @json values, is then still
// refused by the compacted form check (ErrNotCompactedForm), which
// WithLegacyDocuments lifts for a hex proof.
//
// A direct caller walks the document itself: it passes every member named
// @context, at any depth and those in its proof included, but does not look
// inside a @context value, which is judged whole. For a context that is not
// bundled it gives options a loader that answers only the contexts it chose. A
// @context with inline terms passes only when it is approved whole: put the
// value you know from its issuer, its entries in the same order, into approved
// as one element, []interface{}{known}.
//
// What it leaves to others: what the loader returns for a URL is the caller's
// to pin (§4.6, the check of each context file), and a URL inside an approved
// value goes to the loader only when the document is processed. Since bundled
// and loaded contexts pass in any combination, a holder can drop any context
// but the base one and write its terms under their full IRIs: only a term the
// base context (credentials v1 or v2) defines is safe to read by name; any
// other is read by its IRI or after expansion. The base comes first by the data
// model check, which WithLegacyDocuments skips: there a holder can swap
// credentials/v2 for v1 and hide the terms only v2 defines, so such a caller
// checks @context[0] before reading them.
//
// Besides the loader, options may count the spellings of
// JSONLDOptions.LegacyContextSpellings as bundled; its limits are not read.
func ValidateContext(ctx interface{}, approved []interface{}, options ...JSONLDOptions) error {
	return ldproc.ValidateContext(ctx, approved, options...)
}

// CheckJSONLDLimits refuses doc when it holds more values than
// limits.MaxValues, or their paths take more bytes than limits.MaxPathBytes. It
// counts the values as json-gold reads them and stops once a count passes its
// limit, so a caller can run it on decoded JSON before any other work. A value
// of another Go type, such as a []string or a struct, is converted whole before
// it is counted, and one encoding/json cannot read is refused.
// MaxScopedContextUses needs json-gold and is not checked here.
func CheckJSONLDLimits(doc map[string]interface{}, limits JSONLDLimits) error {
	return ldproc.CheckJSONLDLimits(doc, limits)
}

// ToNQuads serializes a JSON-LD document (compact or expanded) to a sorted slice
// of canonical N-Quad statements. When the document contains no blank nodes the
// sorted N-Quads are already canonical per RDFC-1.0; callers that may have blank
// nodes should canonicalize with an id map instead (see CanonicalizeWithIdMap).
//
// options, when given, bounds the work and loads contexts (JSONLDOptions).
func ToNQuads(input interface{}, options ...JSONLDOptions) ([]string, error) {
	return ldproc.ToNQuads(input, options...)
}

// SortNQuads returns the statements sorted lexicographically (canonical order
// for a blank-node-free dataset).
func SortNQuads(nquads []string) []string { return ldproc.SortNQuads(nquads) }

// WithDocumentLoader sets the document loader for JSON-LD processing.
//
// Deprecated: it has no effect; see ProcessorOpt. A context loader is given in
// JSONLDOptions.ContextLoader.
func WithDocumentLoader(loader ld.DocumentLoader) ProcessorOpt {
	return ldproc.WithDocumentLoader(loader)
}

// WithAlgorithm sets the canonicalization algorithm.
//
// Deprecated: it has no effect; see ProcessorOpt.
func WithAlgorithm(alg string) ProcessorOpt { return ldproc.WithAlgorithm(alg) }

// WithRemoveAllInvalidRDF enables removal of invalid RDF during processing.
//
// Deprecated: it has no effect; see ProcessorOpt.
func WithRemoveAllInvalidRDF() ProcessorOpt { return ldproc.WithRemoveAllInvalidRDF() }

// CanonicalizeDocument drops what has no RDF form silently (an undefined term, a relative id), so it must not sign or
// verify. A digest SDK v1.15.1 or earlier anchored can need vc.LegacyHash.
// options, when given, bounds the work (JSONLDOptions).
func CanonicalizeDocument(doc map[string]interface{}, options ...JSONLDOptions) ([]byte, error) {
	return ldproc.CanonicalizeDocument(doc, options...)
}

// CanonicalizeDocumentLossless errors on a term or type no context defines, a relative id, a blank
// node property, and an IRI or language tag that is not well-formed; otherwise same bytes as
// CanonicalizeDocument. What else has no RDF form, such as @index, is dropped.
// options, when given, bounds the work (JSONLDOptions).
func CanonicalizeDocumentLossless(doc map[string]interface{}, options ...JSONLDOptions) ([]byte, error) {
	return ldproc.CanonicalizeDocumentLossless(doc, options...)
}

// ComputeDigest computes the SHA-256 digest of the input data.
func ComputeDigest(data []byte) ([]byte, error) { return ldproc.ComputeDigest(data) }
