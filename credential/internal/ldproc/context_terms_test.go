package ldproc

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// inlineTerms is a context of n unrelated terms, each with an IRI of a real length.
func inlineTerms(n int) map[string]interface{} {
	ctx := make(map[string]interface{}, n)
	for i := 0; i < n; i++ {
		ctx[fmt.Sprintf("t%d", i)] = fmt.Sprintf("https://example.org/vocab#t%d", i)
	}
	return ctx
}

func docWithContext(ctx interface{}, term string) map[string]interface{} {
	return map[string]interface{}{"@context": ctx, "@id": "https://example.org/subject", term: "value"}
}

// prefixChain is t0 and then links terms, each the one before it plus one
// suffix, so that links terms of value bytes each are in use as prefixes.
func prefixChain(links, value int) map[string]interface{} {
	ctx := map[string]interface{}{"t0": "https://example.org/"}
	for i := 1; i <= links; i++ {
		name := fmt.Sprintf("t%d", i-1)
		ctx[fmt.Sprintf("t%d", i)] = name + ":" + strings.Repeat("x", value-len(name)-2) + "/"
	}
	ctx["last"] = fmt.Sprintf("t%d:last", links)
	return ctx
}

func termEntries() map[string]func(map[string]interface{}) error {
	entries := canonicalizers()
	entries["ExpandJSONLD"] = func(d map[string]interface{}) error { _, err := ExpandJSONLD(d); return err }
	entries["ToRDFNQuads"] = func(d map[string]interface{}) error { _, err := ToRDFNQuads(d); return err }
	entries["ToNQuads"] = func(d map[string]interface{}) error { _, err := ToNQuads(d); return err }
	// The compacted-form check expands again after the proof, whatever suite
	// verified it, so it holds to the same inline-context limit. It needs a
	// bundled context next to the inline one.
	entries["CompactedForms"] = func(d map[string]interface{}) error {
		d["@context"] = []interface{}{"https://www.w3.org/ns/credentials/v2", d["@context"]}
		_, _, err := CompactedForms(d)
		return err
	}
	return entries
}

func TestContextTerms_InlineLimit(t *testing.T) {
	for fn, entry := range termEntries() {
		t.Run(fn, func(t *testing.T) {
			if err := entry(docWithContext(inlineTerms(maxInlineContextTerms), "t0")); err != nil {
				t.Fatalf("at the limit: %v", err)
			}
			err := entry(docWithContext(inlineTerms(maxInlineContextTerms+1), "t0"))
			if !errors.Is(err, ErrTooManyContextTerms) {
				t.Fatalf("one past the limit: %v", err)
			}
		})
	}
}

// Contexts inside the document count, wherever they are, as do scoped ones and
// the nested form json-gold reads through.
func TestContextTerms_InlineCountReachesEveryContext(t *testing.T) {
	over := inlineTerms(maxInlineContextTerms + 1)
	for name, doc := range map[string]map[string]interface{}{
		"node": {
			"@context": map[string]interface{}{"knows": "https://example.org/knows"},
			"knows":    []interface{}{map[string]interface{}{"@context": over, "t0": "value"}},
		},
		"array":  {"@context": []interface{}{inlineTerms(1), over}, "t0": "value"},
		"nested": {"@context": []interface{}{map[string]interface{}{"@context": over}}, "t0": "value"},
		"scoped": {"@context": map[string]interface{}{"t0": map[string]interface{}{"@id": "https://example.org/t0", "@context": over}}, "t0": "value"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ExpandJSONLD(doc); !errors.Is(err, ErrTooManyContextTerms) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestContextTerms_RemoteLimit(t *testing.T) {
	bodies := map[string]string{}
	o := serve(func(url string) string { return bodies[url] })
	context := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"@context":{"t0":"https://example.org/t0"`)
		for i := 1; i < n; i++ {
			fmt.Fprintf(&b, `,"t%d":"https://example.org/t%d"`, i, i)
		}
		b.WriteString(`}}`)
		return b.String()
	}
	bodies[loaderHost+"at"] = context(maxContextTerms)
	bodies[loaderHost+"past"] = context(maxContextTerms + 1)

	if _, err := CanonicalizeDocument(docUsing(loaderHost+"at", "t0"), o); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if _, err := CanonicalizeDocument(docUsing(loaderHost+"past", "t0"), o); !errors.Is(err, ErrTooManyContextTerms) {
		t.Fatalf("one past the limit: %v", err)
	}
}

// A context named many times is many parses of the same terms, not more terms:
// a presentation repeats one context per credential.
func TestContextTerms_RepeatedContextCountsOnce(t *testing.T) {
	o := serve(func(string) string {
		var b strings.Builder
		b.WriteString(`{"@context":{"t0":"https://example.org/t0"`)
		for i := 1; i < maxContextTerms/2; i++ {
			fmt.Fprintf(&b, `,"t%d":"https://example.org/t%d"`, i, i)
		}
		b.WriteString(`}}`)
		return b.String()
	})

	doc := docUsing(loaderHost+"ctx", "t0")
	doc["knows"] = map[string]interface{}{"@context": []interface{}{loaderHost + "ctx", map[string]interface{}{"knows": "https://example.org/knows"}}, "t0": "value"}
	doc["@context"] = []interface{}{loaderHost + "ctx", map[string]interface{}{"knows": "https://example.org/knows"}}
	if _, err := Canonicalize(doc, o); err != nil {
		t.Fatal(err)
	}
}

func TestContextTerms_LengthLimit(t *testing.T) {
	long := func(n int) string {
		prefix := "https://example.org/"
		return prefix + strings.Repeat("x", n-len(prefix))
	}
	base := func(n int) map[string]interface{} {
		return map[string]interface{}{"@context": map[string]interface{}{"@base": long(n), "term": "https://example.org/term"}, "@id": "https://example.org/subject", "term": "value"}
	}
	shapes := map[string]func(n int) map[string]interface{}{
		"term IRI": func(n int) map[string]interface{} {
			return docWithContext(map[string]interface{}{"term": long(n)}, "term")
		},
		"term @id": func(n int) map[string]interface{} {
			return docWithContext(map[string]interface{}{"term": map[string]interface{}{"@id": long(n)}}, "term")
		},
		"term name": func(n int) map[string]interface{} {
			name := strings.Repeat("x", n)
			return docWithContext(map[string]interface{}{"@vocab": "https://example.org/", name: "https://example.org/term"}, name)
		},
		"@vocab": func(n int) map[string]interface{} {
			return docWithContext(map[string]interface{}{"@vocab": long(n)}, "term")
		},
		"@base": base,
	}
	shapes["name with @"] = func(n int) map[string]interface{} {
		return docWithContext(map[string]interface{}{"@1": long(n), "term": "https://example.org/term"}, "term")
	}
	for name, doc := range shapes {
		t.Run(name, func(t *testing.T) {
			if err := termEntries()["Canonicalize"](doc(maxContextTermBytes)); err != nil {
				t.Fatalf("at the limit: %v", err)
			}
			err := termEntries()["Canonicalize"](doc(maxContextTermBytes + 1))
			if !errors.Is(err, ErrContextTermTooLong) {
				t.Fatalf("one past the limit: %v", err)
			}
		})
	}
}

// What a chain adds to an IRI is bounded however it is spread over terms.
func TestContextTerms_ChainLimit(t *testing.T) {
	const value = 100
	links := maxContextTermBytes / value
	spare := maxContextTermBytes % value

	at := prefixChain(links, value)
	at["t0"] = "urn:" + strings.Repeat("x", spare-6) + ":/"
	// A root with no // is a link of the chain too, and so is every suffix.
	if _, err := Canonicalize(docWithContext(at, "last")); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	past := prefixChain(links, value)
	past["t0"] = "urn:" + strings.Repeat("x", spare-5) + ":/"
	if _, err := Canonicalize(docWithContext(past, "last")); !errors.Is(err, ErrContextTermTooLong) {
		t.Fatalf("one past the limit: %v", err)
	}
}

// Every way json-gold joins two strings into an IRI has to count.
func TestContextTerms_ChainShapes(t *testing.T) {
	suffix := strings.Repeat("x", 1000) + "/"
	vocabChain := []interface{}{map[string]interface{}{"@vocab": "https://example.org/"}}
	for i := 0; i < 4; i++ {
		vocabChain = append(vocabChain, map[string]interface{}{"@vocab": suffix})
	}
	aliases := map[string]interface{}{"t0": "https://example.org/"}
	for i := 1; i < 4; i++ {
		// a0 is t0 under another name, so the chain never names t0 as a prefix.
		aliases[fmt.Sprintf("a%d", i-1)] = fmt.Sprintf("t%d", i-1)
		aliases[fmt.Sprintf("t%d", i)] = fmt.Sprintf("a%d:%s", i-1, suffix)
	}
	aliases["last"] = "t3:last"
	twoNames := []interface{}{
		map[string]interface{}{"a": "https://example.org/", "b": "a:" + suffix},
		map[string]interface{}{"a": "b:" + suffix},
		map[string]interface{}{"b": "a:" + suffix},
		map[string]interface{}{"a": "b:" + suffix, "last": "a:last"},
	}
	atNames := map[string]interface{}{"@0": "https://example.org/", "last": "@3:last"}
	for i := 1; i < 4; i++ {
		atNames[fmt.Sprintf("@%d", i)] = fmt.Sprintf("@%d:%s", i-1, suffix)
	}
	// steps puts the same contexts one after another, four times.
	steps := func(first map[string]interface{}, step ...map[string]interface{}) []interface{} {
		ctx := []interface{}{first}
		for i := 0; i < 4; i++ {
			for _, s := range step {
				ctx = append(ctx, s)
			}
		}
		return append(ctx, map[string]interface{}{"last": "https://example.org/last"})
	}
	type terms = map[string]interface{}
	noIRI := terms{}
	// Here each name with :// is defined before the first term that uses it.
	namesFirst := []interface{}{terms{"p0": "https://example.org/"}}
	for i := 1; i < 5; i++ {
		name := fmt.Sprintf("p%d://%s", i-1, suffix)
		namesFirst = append(namesFirst, terms{name: noIRI}, terms{fmt.Sprintf("p%d", i): name})
	}
	namesFirst = append(namesFirst, terms{"last": "https://example.org/last"})
	compactNames := []interface{}{map[string]interface{}{"t0": "https://example.org/"}}
	for i := 1; i < 4; i++ {
		compactNames = append(compactNames, map[string]interface{}{
			"@vocab":            fmt.Sprintf("t%d:%s", i-1, suffix),
			"t" + fmt.Sprint(i): map[string]interface{}{},
		})
	}

	for name, ctx := range map[string]interface{}{
		"@vocab":        vocabChain,
		"aliases":       aliases,
		"two names":     twoNames,
		"compact names": compactNames,
		"names with @":  atNames,

		"@vocab of a colon first": steps(terms{"@vocab": "https://example.org/"}, terms{"@vocab": ":" + suffix}),
		"@vocab of ://":           steps(terms{"@vocab": "https://example.org/"}, terms{"@vocab": "://" + suffix}),
		"@vocab that is a term":   steps(terms{"@vocab": "https://example.org/"}, terms{"a:": suffix}, terms{"@vocab": "a:"}),
		"alias of a name with ://": steps(terms{"p": "https://example.org/"},
			terms{"p://" + suffix: noIRI}, terms{"p": "p://" + suffix}),
		"names with :// first": namesFirst,
		"alias of a name with _": steps(terms{"_": "https://example.org/"},
			terms{"_:" + suffix: noIRI}, terms{"_": "_:" + suffix}),
		"@base of a path with ://": steps(terms{"@base": "https://example.org/"}, terms{"@base": "./p://" + suffix}),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ExpandJSONLD(docWithContext(ctx, "last")); !errors.Is(err, ErrContextTermTooLong) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// A chain that crosses from the document into a remote context and back is one
// chain, whichever of the two the budget reads first.
func TestContextTerms_ChainCrossesInlineAndRemote(t *testing.T) {
	suffix := strings.Repeat("x", 1000) + "/"
	o := serve(func(string) string { return fmt.Sprintf(`{"@context":{"t1":"t0:%[1]s","t3":"t2:%[1]s"}}`, suffix) })

	ctx := []interface{}{
		map[string]interface{}{"t0": "https://example.org/"},
		loaderHost + "ctx",
		map[string]interface{}{"t2": "t1:" + suffix, "t4": "t3:" + suffix, "last": "t4:last"},
	}
	if _, err := ExpandJSONLD(docWithContext(ctx, "last"), o); !errors.Is(err, ErrContextTermTooLong) {
		t.Fatalf("got %v", err)
	}
}

// What real contexts look like must pass with room: many terms over a few
// prefixes, and aliases, none of which is a chain.
func TestContextTerms_AcceptsRealShapes(t *testing.T) {
	ctx := map[string]interface{}{
		"schema": "https://schema.org/",
		"xsd":    "http://www.w3.org/2001/XMLSchema#",
		"ex":     "urn:example:",
		"id":     "@id",
		"type":   "@type",
	}
	for i := 0; i < maxInlineContextTerms-len(ctx)-2; i++ {
		ctx[fmt.Sprintf("t%d", i)] = map[string]interface{}{"@id": fmt.Sprintf("schema:t%d", i), "@type": "xsd:string"}
	}
	ctx["alias"] = "t0"
	ctx["self"] = "self"
	ctx["@vocab"] = "https://example.org/vocab#"
	// JSON-LD ignores this name, so what it holds is no term's.
	ctx["@comment"] = strings.Repeat("a note ", 300)
	if _, err := Canonicalize(docWithContext(ctx, "alias")); err != nil {
		t.Fatal(err)
	}
}

// JSON-LD joins a blank node, a keyword or a name in the form of one to nothing,
// however often a document names it.
func TestContextTerms_NoChainInWhatStandsAlone(t *testing.T) {
	for _, vocab := range []string{"_:b", "@none", "@Note"} {
		var ctx []interface{}
		for i := 0; i < maxContextTermBytes; i++ {
			ctx = append(ctx, map[string]interface{}{"@vocab": vocab})
		}
		ctx = append(ctx, map[string]interface{}{"@vocab": "https://example.org/"})
		if _, err := ExpandJSONLD(docWithContext(ctx, "last")); err != nil {
			t.Errorf("%s: %v", vocab, err)
		}
	}
}

// iriString is a named string type, as a caller's own IRI type would be.
type iriString string

// A document built in Go reaches json-gold with values of any type
// encoding/json marshals, and json-gold reads them as that JSON, so the limits
// hold for them too, wherever they sit.
func TestContextTerms_GoTypedContext(t *testing.T) {
	typedTerms := func(n int) map[string]string {
		ctx := make(map[string]string, n)
		for i := 0; i < n; i++ {
			ctx[fmt.Sprintf("t%d", i)] = fmt.Sprintf("https://example.org/vocab#t%d", i)
		}
		return ctx
	}
	long := "https://example.org/" + strings.Repeat("x", maxContextTermBytes)
	type termDef struct {
		ID string `json:"@id"`
	}
	embedded := func() map[string]interface{} {
		return map[string]interface{}{
			"@context": map[string]interface{}{"@vocab": "https://example.org/"},
			"@id":      "https://example.org/subject",
			"x":        []map[string]interface{}{{"@context": inlineTerms(maxInlineContextTerms + 1), "t0": "v"}},
		}
	}
	for name, tc := range map[string]struct {
		doc  map[string]interface{}
		want error
	}{
		"map[string]string":             {docWithContext([]interface{}{typedTerms(maxInlineContextTerms + 1)}, "t0"), ErrTooManyContextTerms},
		"[]map[string]string":           {docWithContext([]map[string]string{typedTerms(maxInlineContextTerms + 1)}, "t0"), ErrTooManyContextTerms},
		"embedded []map context":        {embedded(), ErrTooManyContextTerms},
		"long IRI in map[string]string": {docWithContext(map[string]string{"term": long}, "term"), ErrContextTermTooLong},
		"long @id in a struct":          {docWithContext(map[string]interface{}{"term": termDef{ID: long}}, "term"), ErrContextTermTooLong},
		"long @id of a named type":      {docWithContext(map[string]interface{}{"term": map[string]interface{}{"@id": iriString(long)}}, "term"), ErrContextTermTooLong},
		"long @id behind a pointer":     {docWithContext(map[string]interface{}{"term": map[string]interface{}{"@id": &long}}, "term"), ErrContextTermTooLong},
		"long @id as json.RawMessage":   {docWithContext(map[string]interface{}{"term": map[string]interface{}{"@id": json.RawMessage(`"` + long + `"`)}}, "term"), ErrContextTermTooLong},
		"long @vocab of a named type":   {docWithContext(map[string]interface{}{"@vocab": iriString(long)}, "term"), ErrContextTermTooLong},
	} {
		t.Run(name, func(t *testing.T) {
			for fn, entry := range termEntries() {
				err := entry(tc.doc)
				if fn == "CanonicalizeDocument" || fn == "LegacyCanonicalizeDocument" {
					// The legacy path writes typed values as value objects,
					// which json-gold refuses in a context or never reads as
					// one.
					continue
				}
				if !errors.Is(err, tc.want) {
					t.Fatalf("%s: err = %v, want %v", fn, err, tc.want)
				}
			}
		})
	}
}

// A document built in Go that contains itself is refused, not walked until the
// stack runs out.
func TestStandardize_CycleRefused(t *testing.T) {
	doc := map[string]interface{}{"@context": map[string]interface{}{"@vocab": "https://example.org/"}, "@id": "urn:x"}
	doc["self"] = doc
	if _, err := Canonicalize(doc); err == nil || !strings.Contains(err.Error(), "nested deeper") {
		t.Fatalf("err = %v, want the nesting limit", err)
	}
}

// Compaction processes ctx and expands its input again, so an inline context
// in either is held to the same limit as on every other entry.
func TestCompactJSONLD_InlineLimit(t *testing.T) {
	expanded, err := ExpandJSONLD(docWithContext(inlineTerms(2), "t0"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompactJSONLD(expanded, inlineTerms(maxInlineContextTerms)); err != nil {
		t.Fatalf("ctx at the limit: %v", err)
	}
	if _, err := CompactJSONLD(expanded, inlineTerms(maxInlineContextTerms+1)); !errors.Is(err, ErrTooManyContextTerms) {
		t.Fatalf("ctx one past the limit: %v", err)
	}
	withContext := []interface{}{docWithContext(inlineTerms(maxInlineContextTerms+1), "t0")}
	if _, err := CompactJSONLD(withContext, inlineTerms(2)); !errors.Is(err, ErrTooManyContextTerms) {
		t.Fatalf("input context one past the limit: %v", err)
	}
	typed := map[string]string{"t0": "https://example.org/vocab#t0"}
	for i := 1; i <= maxInlineContextTerms; i++ {
		typed[fmt.Sprintf("t%d", i)] = fmt.Sprintf("https://example.org/vocab#t%d", i)
	}
	if _, err := CompactJSONLD(expanded, typed); !errors.Is(err, ErrTooManyContextTerms) {
		t.Fatalf("map[string]string ctx one past the limit: %v", err)
	}
}
