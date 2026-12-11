package processor

import (
	"fmt"
	"strings"

	"github.com/pilacorp/json-gold/ld"
	legacyld "github.com/piprate/json-gold/ld"
)

// LegacyCanonicalizeDocument returns the bytes CanonicalizeDocument gave in SDK
// v1.15.1 and earlier, which ran on piprate/json-gold v0.7.0. It exists to
// derive a digest one of those releases stored, so it must not sign or verify.
// limits, when given, bounds the work by MaxValues; piprate/json-gold cannot
// count scoped contexts, so MaxScopedContextUses has no effect.
func LegacyCanonicalizeDocument(doc map[string]interface{}, limits ...JSONLDLimits) (out []byte, err error) {
	defer finishJSONLD(&err, "legacy canonicalize document")
	if _, err := limitsFor(doc, limits); err != nil {
		return nil, err
	}
	std, err := standardizeToJSONLD(doc)
	if err != nil {
		return nil, err
	}
	expanded, opts, err := legacyExpand(std, false)
	if err != nil {
		return nil, err
	}
	return legacyNQuads(expanded, opts)
}

// LegacyCanonicalize returns the bytes Canonicalize gave in SDK v1.11.0 to
// v1.15.1, for the same use and under the same limits as
// LegacyCanonicalizeDocument.
func LegacyCanonicalize(doc map[string]interface{}, limits ...JSONLDLimits) (out []byte, err error) {
	defer finishJSONLD(&err, "legacy canonicalize")
	if _, err := limitsFor(doc, limits); err != nil {
		return nil, err
	}
	std, err := standardizeForCanonicalization(doc)
	if err != nil {
		return nil, err
	}
	expanded, opts, err := legacyExpand(std, true)
	if err != nil {
		return nil, err
	}
	// Those releases refused both. They also refused a relative @type or @id
	// inside an @json value, which these checks take as data: such a document
	// gets bytes here, and no digest of it was stored.
	if err := checkExpandedTypes(expanded); err != nil {
		return nil, err
	}
	if err := rejectRelativeIDs(expanded); err != nil {
		return nil, err
	}
	canonical, err := legacyNQuads(expanded, opts)
	if err != nil {
		return nil, err
	}
	if len(canonical) == 0 {
		return nil, fmt.Errorf("canonicalization produced no N-Quads; the document has no @context or no JSON-LD terms")
	}
	return canonical, nil
}

// legacyExpand expands std, which json-gold may change, under the context
// limits every other operation has.
func legacyExpand(std interface{}, safeMode bool) ([]interface{}, *legacyld.JsonLdOptions, error) {
	budget := newContextBudget()
	budget.terms.addDocument(std)
	if err := budget.terms.check(maxInlineContextTerms); err != nil {
		return nil, nil, fmt.Errorf("expand: %w", err)
	}
	opts := legacyld.NewJsonLdOptions("")
	opts.DocumentLoader = legacyLoader{budget}
	opts.SafeMode = safeMode
	expanded, err := legacyld.NewJsonLdProcessor().Expand(std, opts)
	if err != nil {
		return nil, nil, fmt.Errorf("expand: %w", err)
	}
	return expanded, opts, nil
}

// legacyContextURLs maps the spellings v1.15.1 and earlier bundled, and
// wellKnownContexts does not, to the URL the same context is bundled under.
var legacyContextURLs = map[string]string{
	"https://www.w3.org/ns/credentials/v2.jsonld":          "https://www.w3.org/ns/credentials/v2",
	"https://www.w3.org/ns/credentials/examples/v2.jsonld": "https://www.w3.org/ns/credentials/examples/v2",
}

// legacyLoader hands the contexts of a contextBudget to piprate/json-gold.
type legacyLoader struct{ budget *contextBudget }

// LoadDocument implements legacyld.DocumentLoader.
func (l legacyLoader) LoadDocument(url string) (*legacyld.RemoteDocument, error) {
	if bundled, ok := legacyContextURLs[url]; ok {
		url = bundled
	}
	doc, err := l.budget.LoadDocument(url)
	if err != nil {
		return nil, err
	}
	// json-gold reads the two URLs only when it is given a URL to expand.
	return &legacyld.RemoteDocument{Document: doc.Document}, nil
}

// legacyNQuads is canonicalNQuads on piprate/json-gold, behind the same limit
// on the search URDNA2015 does.
func legacyNQuads(expanded []interface{}, opts *legacyld.JsonLdOptions) ([]byte, error) {
	dataset, err := legacyld.NewJsonLdApi().ToRDF(expanded, opts)
	if err != nil {
		return nil, fmt.Errorf("to rdf: %w", err)
	}
	if blankNodeWork(forkDataset(dataset)) > maxBlankNodeWork {
		return nil, fmt.Errorf("normalize: %w", ErrBlankNodeWork)
	}
	na := legacyld.NewNormalisationAlgorithm(legacyld.AlgorithmURDNA2015)
	na.Normalize(dataset)
	var b strings.Builder
	serializer := &legacyld.NQuadRDFSerializer{}
	for _, q := range na.Quads() {
		name := "@default"
		if q.Graph != nil {
			name = q.Graph.GetValue()
		}
		one := &legacyld.RDFDataset{Graphs: map[string][]*legacyld.Quad{name: {q}}}
		if err := serializer.SerializeTo(&b, one); err != nil {
			return nil, fmt.Errorf("normalize: %w", err)
		}
	}
	return []byte(b.String()), nil
}

// forkDataset copies a dataset into the fork's types, for blankNodeWork.
func forkDataset(dataset *legacyld.RDFDataset) *ld.RDFDataset {
	out := &ld.RDFDataset{Graphs: make(map[string][]*ld.Quad, len(dataset.Graphs))}
	for graph, quads := range dataset.Graphs {
		for _, q := range quads {
			out.Graphs[graph] = append(out.Graphs[graph],
				ld.NewQuad(forkNode(q.Subject), forkNode(q.Predicate), forkNode(q.Object), graph))
		}
	}
	return out
}

func forkNode(n legacyld.Node) ld.Node {
	switch v := n.(type) {
	case legacyld.BlankNode:
		return ld.NewBlankNode(v.Attribute)
	case legacyld.Literal:
		return ld.NewLiteral(v.Value, v.Datatype, v.Language)
	default:
		return ld.NewIRI(n.GetValue())
	}
}
