package processor

import (
	"errors"
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/internal/nquads"
	"github.com/pilacorp/json-gold/ld"
	legacyld "github.com/piprate/json-gold/ld"
)

// LegacyCanonicalizeDocument returns the bytes CanonicalizeDocument gave in SDK
// v1.15.1 and earlier, which ran on piprate/json-gold v0.7.0. It exists to
// derive a digest one of those releases stored, and to check a legacy hex proof
// under jsonmap.WithLossyLegacyHex; it must not sign.
// limits, when given, bounds the work (JSONLDLimits); a document of more than
// LegacyMaxValues values is refused whatever limits say.
//
// It serves only documents and records of SDK v1.15.1 and earlier, and is
// removed together with vc.WithLegacyDocuments in a later minor release.
func LegacyCanonicalizeDocument(doc map[string]interface{}, limits ...JSONLDLimits) (out []byte, err error) {
	defer finishJSONLD(&err, "legacy canonicalize document")
	l, err := legacyLimitsFor(doc, limits)
	if err != nil {
		return nil, err
	}
	if err := checkScopedContextUses(doc, standardizeToJSONLD, l); err != nil {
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
//
// It serves only documents and records of SDK v1.15.1 and earlier, and is
// removed together with vc.WithLegacyDocuments in a later minor release.
func LegacyCanonicalize(doc map[string]interface{}, limits ...JSONLDLimits) (out []byte, err error) {
	defer finishJSONLD(&err, "legacy canonicalize")
	l, err := legacyLimitsFor(doc, limits)
	if err != nil {
		return nil, err
	}
	if err := checkScopedContextUses(doc, standardizeForCanonicalization, l); err != nil {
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
		return nil, nquads.ErrEmpty
	}
	return canonical, nil
}

// LegacyMaxValues is the most values (JSONLDLimits.MaxValues) a document may
// hold for LegacyCanonicalizeDocument and LegacyCanonicalize, whatever limits
// the caller passes. piprate/json-gold v0.7.0 takes time that grows with the
// square of the values one property holds (20,000 take seconds), and the
// credentials those releases issued are far smaller.
//
// It serves only documents and records of SDK v1.15.1 and earlier, and is
// removed together with vc.WithLegacyDocuments in a later minor release.
const LegacyMaxValues = 10000

// ErrLegacyTooManyValues is returned when a document holds more than
// LegacyMaxValues values. It is not ErrTooManyValues: the caller's limits did
// not refuse the document, and the standard form may still take it.
var ErrLegacyTooManyValues = errors.New("document exceeds the values the old canonical forms take")

// legacyLimitsFor is limitsFor that then holds doc to LegacyMaxValues, so a
// caller's lower MaxValues is the one reported.
func legacyLimitsFor(doc map[string]interface{}, limits []JSONLDLimits) (JSONLDLimits, error) {
	l, err := limitsFor(doc, limits)
	if err != nil {
		return JSONLDLimits{}, err
	}
	if err := checkValues(doc, JSONLDLimits{MaxValues: LegacyMaxValues}); err != nil {
		if errors.Is(err, ErrTooManyValues) {
			return JSONLDLimits{}, fmt.Errorf("%w: limit is %d (processor.LegacyMaxValues)", ErrLegacyTooManyValues, LegacyMaxValues)
		}
		return JSONLDLimits{}, err
	}
	return l, nil
}

// checkScopedContextUses holds doc to limits.MaxScopedContextUses, which
// piprate/json-gold cannot count: pilacorp/json-gold expands its own copy and
// stops at the limit. It loads the same contexts the legacy run does
// (forkLegacyLoader over a budget of its own) and a panic of pilacorp/json-gold
// leaves the verdict to the legacy run. It is stricter than that run in one
// way: pilacorp/json-gold loads every scoped context a context defines, used or
// not, so with the limit set a document whose unused term has a scoped context
// that does not load is refused, where the legacy run would accept it. The
// check stops at the first such error so that run does not load the same
// context again.
func checkScopedContextUses(doc map[string]interface{}, standardize func(map[string]interface{}) (map[string]interface{}, error), limits JSONLDLimits) (err error) {
	if limits.MaxScopedContextUses <= 0 {
		return nil
	}
	std, err := standardize(doc)
	if err != nil {
		return err
	}
	budget := newContextBudget(limits)
	budget.terms.addDocument(std)
	if err := budget.terms.check(maxInlineContextTerms); err != nil {
		return fmt.Errorf("expand: %w", err)
	}
	defer func() {
		if recover() != nil {
			err = nil
		}
	}()
	opts := ld.NewJsonLdOptions("")
	opts.DocumentLoader = forkLegacyLoader{budget}
	opts.MaxRemoteContexts = maxContextLoads
	limits.apply(opts)
	_, err = ld.NewJsonLdProcessor().Expand(std, opts)
	err = markScopedContextOverflow(markContextOverflow(err))
	for _, refused := range []error{ErrTooManyScopedContextUses, ErrContextLoad, ErrContextAddress,
		ErrContextScheme, ErrContextRequests, ErrContextOverflow} {
		if errors.Is(err, refused) {
			return err
		}
	}
	return nil
}

// forkLegacyLoader is legacyLoader for pilacorp/json-gold.
type forkLegacyLoader struct{ budget *contextBudget }

// LoadDocument implements ld.DocumentLoader.
func (l forkLegacyLoader) LoadDocument(url string) (*ld.RemoteDocument, error) {
	if bundled, ok := legacyContextURLs[url]; ok {
		url = bundled
	}
	return l.budget.LoadDocument(url)
}

// legacyExpand expands std, which json-gold may change, under the context
// limits every other operation has.
func legacyExpand(std interface{}, safeMode bool) ([]interface{}, *legacyld.JsonLdOptions, error) {
	// legacyLoader maps the old spellings itself.
	budget := newContextBudget(JSONLDLimits{})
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
