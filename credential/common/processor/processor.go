package processor

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"sync/atomic"

	"github.com/pilacorp/json-gold/ld"
)

// ProcessorOpt represents an option for JSON-LD processing.
//
// Deprecated: no function in this package takes a ProcessorOpt, so these
// options have no effect. They will be removed.
type ProcessorOpt func(*ProcessorOptions)

// ProcessorOptions holds configuration for JSON-LD processing.
//
// Deprecated: nothing reads it; see ProcessorOpt.
type ProcessorOptions struct {
	documentLoader   ld.DocumentLoader
	algorithm        string
	removeInvalidRDF bool
	SchemaLoader     *CredentialSchemaLoader
}

// WithDocumentLoader sets the document loader for JSON-LD processing.
//
// Deprecated: it has no effect; see ProcessorOpt. To change how contexts are
// fetched, use SetDocumentLoaderHTTPClient.
func WithDocumentLoader(loader ld.DocumentLoader) ProcessorOpt {
	return func(p *ProcessorOptions) {
		p.documentLoader = loader
	}
}

// WithAlgorithm sets the canonicalization algorithm.
//
// Deprecated: it has no effect; see ProcessorOpt.
func WithAlgorithm(alg string) ProcessorOpt {
	return func(p *ProcessorOptions) {
		p.algorithm = alg
	}
}

// WithRemoveAllInvalidRDF enables removal of invalid RDF during processing.
//
// Deprecated: it has no effect; see ProcessorOpt.
func WithRemoveAllInvalidRDF() ProcessorOpt {
	return func(p *ProcessorOptions) {
		p.removeInvalidRDF = true
	}
}

//go:embed w3c.credential.v2.json
var w3cCredentialV2Context []byte

//go:embed w3c.credential.examples.v2.json
var w3cCredentialExamplesV2Context []byte

//go:embed w3c.credential.v1.json
var w3cCredentialV1Context []byte

//go:embed w3c.security.data-integrity.v2.json
var w3cSecurityDataIntegrityV2Context []byte

//go:embed w3c.security.v1.json
var w3cSecurityV1Context []byte

//go:embed w3c.security.v2.json
var w3cSecurityV2Context []byte

//go:embed w3c.security.secp256k1-2019.v1.json
var w3cSecuritySecp256k1V1Context []byte

// Fetched 2026-11-21; sha256 82dab514ba44eb18f5d1b0f638c5e140c6a556fbfb5089601bdc0fa5eb8b2581.
//
//go:embed w3c.credential.undefined-terms.v2.json
var w3cCredentialUndefinedTermsV2Context []byte

//go:embed w3c.security.jws-2020.v1.json
var w3cSecurityJWS2020V1Context []byte

// Well-known W3C context URLs mapped to their embedded JSON bytes. These are
// frozen, immutable published contexts, so serving them from embedded copies is
// byte-for-byte equivalent to fetching them — it only removes the network
// dependency (and avoids w3.org rate-limiting / 403s). Only a URL its publisher
// serves goes here: an unpublished spelling would make the SDK accept, offline,
// a document every other processor fails to load.
//
// Two URLs pointing at the same document is a fact callers outside this package
// have to agree with: jsonmap's suite contexts decide whether a document
// already defines the secp256k1 suite by comparing these URLs, so a spelling
// known here but not there makes it append a context on top of @protected terms
// and fail. Adding an entry means checking that list too.
var wellKnownContexts = map[string][]byte{
	"https://www.w3.org/2018/credentials/v1":        w3cCredentialV1Context,
	"https://www.w3.org/2018/credentials/v1.jsonld": w3cCredentialV1Context,
	"https://www.w3.org/ns/credentials/v2":          w3cCredentialV2Context,
	"https://www.w3.org/ns/credentials/examples/v2": w3cCredentialExamplesV2Context,
	// VCDM 2.0 §5.2: a document with terms no other context defines ends its
	// @context with undefined-terms/v2.
	"https://www.w3.org/ns/credentials/undefined-terms/v2": w3cCredentialUndefinedTermsV2Context,
	"https://w3id.org/security/data-integrity/v2":          w3cSecurityDataIntegrityV2Context,
	// security/v1 and /v2 define the Linked Data Signature terms
	// (EcdsaSecp256k1Signature2019, jws, proofPurpose, challenge, domain).
	// The SDK never writes either onto a document — it writes the narrow suite
	// context below — but it accepts security/v2 when a caller put it there
	// first, and then canonicalization has to load it. v2 imports v1 by URL, so
	// dropping either one would send that load to the network, which is the one
	// thing bundling these is for.
	"https://w3id.org/security/v1": w3cSecurityV1Context,
	"https://w3id.org/security/v2": w3cSecurityV2Context,
	// The narrow context for EcdsaSecp256k1Signature2019 alone. A VC 2.0
	// document gets this one: credentials/v2 does not define the suite, and
	// this defines nothing else that could collide with it.
	"https://w3id.org/security/suites/secp256k1-2019/v1": w3cSecuritySecp256k1V1Context,
	// The context of JsonWebSignature2020 (W3C CCG, CG-FINAL 2022-07-21). No
	// base context defines that suite, so signing adds this one to the
	// document, and the proof configuration is canonicalized against it.
	"https://w3id.org/security/suites/jws-2020/v1": w3cSecurityJWS2020V1Context,
}

// localContextDocumentLoader wraps a default loader and checks for local context files first
type localContextDocumentLoader struct {
	fallback atomic.Pointer[cachingDocumentLoader]
}

// LoadDocument implements ld.DocumentLoader interface
func (l *localContextDocumentLoader) LoadDocument(url string) (*ld.RemoteDocument, error) {
	// Check if this is a well-known context that should be loaded locally
	if doc := loadLocalContext(url); doc != nil {
		return doc, nil
	}

	// Fallback to default loader (network)
	return l.fallback.Load().LoadDocument(url)
}

// loadLocalContext attempts to load a context from embedded data.
func loadLocalContext(url string) *ld.RemoteDocument {
	data, ok := wellKnownContexts[url]
	if !ok || len(data) == 0 {
		return nil
	}

	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil
	}

	return &ld.RemoteDocument{
		DocumentURL: url,
		Document:    doc,
	}
}

// defaultDocumentLoader is a shared caching loader to prevent repeated fetches across function calls.
var defaultDocumentLoader = &localContextDocumentLoader{}

func init() {
	// Cache only network fetches. Bundled local contexts are re-parsed fresh on
	// every call (loadLocalContext json-unmarshals a new object each time) so
	// json-gold can never mutate a shared cached context — that sharing caused
	// intermittent "@protected ... not bool" panics once concurrency increased.
	SetDocumentLoaderHTTPClient(nil)
}

// finishJSONLD runs deferred at every entry into json-gold. It converts a panic
// from the library into an error, so adversarial input cannot crash the
// process, and marks json-gold's own limit on remote contexts as
// ErrContextOverflow, so callers check one sentinel whichever limit stopped the
// operation.
func finishJSONLD(err *error, op string) {
	if r := recover(); r != nil {
		*err = fmt.Errorf("%s: malformed JSON-LD input: %v", op, r)
		return
	}
	*err = markScopedContextOverflow(markContextOverflow(*err))
}

// CanonicalizeDocument drops what has no RDF form silently (an undefined term, a relative id), so it must not sign or
// verify. A digest SDK v1.15.1 or earlier anchored can need LegacyCanonicalizeDocument.
// limits, when given, bounds the work (JSONLDLimits).
func CanonicalizeDocument(doc map[string]interface{}, limits ...JSONLDLimits) ([]byte, error) {
	return canonicalizeDocument(doc, false, limits)
}

// CanonicalizeDocumentLossless errors on a term or type no context defines, a relative id, a blank
// node property, and an IRI or language tag that is not well-formed; otherwise same bytes as
// CanonicalizeDocument. What else has no RDF form, such as @index, CompactedForms lets a caller see.
// limits, when given, bounds the work (JSONLDLimits).
func CanonicalizeDocumentLossless(doc map[string]interface{}, limits ...JSONLDLimits) ([]byte, error) {
	return canonicalizeDocument(doc, true, limits)
}

func canonicalizeDocument(doc map[string]interface{}, safeMode bool, limits []JSONLDLimits) (out []byte, err error) {
	if doc == nil {
		return nil, fmt.Errorf("failed to canonicalize document: document is nil")
	}
	defer finishJSONLD(&err, "canonicalize document")
	l, err := limitsFor(doc, limits)
	if err != nil {
		return nil, fmt.Errorf("failed to canonicalize document: %w", err)
	}
	processor := ld.NewJsonLdProcessor()
	// The steps of processor.Normalize, which cannot stop between them to
	// check the cost, and which drops SafeMode.
	jsonldOptions := ld.NewJsonLdOptions("")
	jsonldOptions.DocumentLoader = newContextBudget(l)
	jsonldOptions.SafeMode = safeMode
	l.apply(jsonldOptions)

	standardizedDoc, err := standardizeToJSONLD(doc)
	if err != nil {
		return nil, fmt.Errorf("failed to standardize to JSON-LD: %w", err)
	}
	if err := limitInlineContexts(jsonldOptions, standardizedDoc); err != nil {
		return nil, fmt.Errorf("failed to normalize document: %w", err)
	}

	// processor.ToRDF in its two steps, to check what expansion kept.
	expanded, err := processor.Expand(standardizedDoc, jsonldOptions)
	if err != nil {
		return nil, fmt.Errorf("failed to normalize document: %w", err)
	}
	if safeMode {
		if err := rejectDropped(expanded); err != nil {
			return nil, fmt.Errorf("failed to normalize document: %w", err)
		}
	}
	dataset, err := ld.NewJsonLdApi().ToRDF(expanded, jsonldOptions)
	if err != nil {
		return nil, fmt.Errorf("failed to normalize document: %w", err)
	}

	canonicalized, err := normalizeDataset(dataset)
	if err != nil {
		return nil, fmt.Errorf("failed to normalize document: %w", err)
	}

	return []byte(canonicalized), nil
}

// ComputeDigest computes the SHA-256 digest of the input data.
func ComputeDigest(data []byte) ([]byte, error) {
	if data == nil {
		return nil, fmt.Errorf("failed to compute digest: input data is nil")
	}
	hash := sha256.Sum256(data)
	return hash[:], nil
}

// standardizeForCanonicalization returns the document as the JSON json-gold
// reads it (asJSONData), so the inline-context limits checked on the result read what
// json-gold processes. Native JSON types are kept (numbers stay numeric,
// booleans stay boolean), so json-gold assigns the XSD datatypes of the
// JSON-LD 1.1 number rules (no fractional part -> xsd:integer, otherwise
// xsd:double) and canonical N-Quads match other conformant processors (e.g.
// digitalbazaar/rdf-canonize). The result is a deep copy, so nothing done to
// the processed tree reaches the caller's document.
//
// The W3C-conformant multibase paths use this. The legacy
// CanonicalizeDocument keeps standardizeToJSONLD (which coerces numbers to
// xsd:string) unchanged, so already-issued ecdsa-rdfc-2019 / secp256k1
// credentials verify exactly as before.
func standardizeForCanonicalization(input map[string]interface{}) (map[string]interface{}, error) {
	if input == nil {
		return nil, fmt.Errorf("failed to standardize to JSON-LD: input is nil")
	}
	data, err := asJSONData(input)
	if err != nil {
		return nil, err
	}
	out, _ := preserveNativeTypes(data).(map[string]interface{})
	return out, nil
}

// preserveNativeTypes deep-copies the maps and slices of a JSON tree and
// keeps every other value as it is.
func preserveNativeTypes(value interface{}) interface{} {
	switch v := value.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(v))
		for k, val := range v {
			out[k] = preserveNativeTypes(val)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(v))
		for i, val := range v {
			out[i] = preserveNativeTypes(val)
		}
		return out
	default:
		// numbers (float64/json.Number), bool, string, nil pass through as-is
		return v
	}
}

// standardizeToJSONLD converts a map to a JSON-LD-compatible format.
func standardizeToJSONLD(input map[string]interface{}) (map[string]interface{}, error) {
	if input == nil {
		return nil, fmt.Errorf("failed to standardize to JSON-LD: input is nil")
	}
	result := make(map[string]interface{})
	for key, value := range input {
		result[key] = convertToJSONLDCompatible(value)
	}
	return result, nil
}

// convertToJSONLDCompatible converts a value to a JSON-LD-compatible format, forcing numeric values to strings.
func convertToJSONLDCompatible(value interface{}) interface{} {
	switch v := value.(type) {
	case string:
		return v // Strings are returned as-is
	case map[string]interface{}:
		result := make(map[string]interface{})
		for key, val := range v {
			result[key] = convertToJSONLDCompatible(val)
		}
		return result
	case []string:
		result := make([]interface{}, len(v))
		for i, val := range v {
			result[i] = convertToJSONLDCompatible(val)
		}
		return result
	case []interface{}:
		result := make([]interface{}, len(v))
		for i, val := range v {
			result[i] = convertToJSONLDCompatible(val)
		}
		return result
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return map[string]interface{}{
			"@value": fmt.Sprintf("%v", v),
			"@type":  "http://www.w3.org/2001/XMLSchema#string",
		}
	case bool:
		return map[string]interface{}{
			"@value": fmt.Sprintf("%v", v),
			"@type":  "http://www.w3.org/2001/XMLSchema#boolean",
		}
	case nil:
		return nil
	default:
		// Fallback to string for any other types
		return map[string]interface{}{
			"@value": fmt.Sprintf("%v", v),
			"@type":  "http://www.w3.org/2001/XMLSchema#string",
		}
	}
}
