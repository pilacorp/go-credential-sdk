package ldproc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestCheckJSONLDLimits_MaxValues(t *testing.T) {
	// 3 members, one of them an array of 2: 5 values.
	doc := map[string]interface{}{"@context": "https://www.w3.org/ns/credentials/v2", "a": "x", "b": []interface{}{"y", "z"}}
	if err := CheckJSONLDLimits(doc, JSONLDLimits{MaxValues: 5}); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if err := CheckJSONLDLimits(doc, JSONLDLimits{MaxValues: 4}); !errors.Is(err, ErrTooManyValues) {
		t.Fatalf("over the limit: err = %v, want ErrTooManyValues", err)
	}
}

// scopedDoc uses the property-scoped term p on n objects. json-gold applies
// the document's context once, p's once for the key and once per object.
func scopedDoc(n int, key string) map[string]interface{} {
	items := make([]interface{}, n)
	for i := range items {
		items[i] = map[string]interface{}{"q": "v"}
	}
	return map[string]interface{}{
		"@context": map[string]interface{}{
			"@vocab": "https://ex.org/",
			"p":      map[string]interface{}{"@id": "https://ex.org/p", "@context": map[string]interface{}{"q": "https://ex.org/q"}},
		},
		key: items,
	}
}

// The limit counts every application of a scoped context, not every key: one
// key over many objects is refused.
func TestMaxScopedContextUses_ObjectsUnderOneKey(t *testing.T) {
	limits := JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxScopedContextUses: 10}}
	if _, err := CanonicalizeNQuads(scopedDoc(8, "p"), limits); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if _, err := CanonicalizeNQuads(scopedDoc(9, "p"), limits); !errors.Is(err, ErrTooManyScopedContextUses) {
		t.Fatalf("over the limit: err = %v, want ErrTooManyScopedContextUses", err)
	}
	if _, err := CanonicalizeNQuads(scopedDoc(10, "p")); err != nil {
		t.Fatalf("no limit: %v", err)
	}
}

// Compaction selects the scoped term for a key written as its IRI, and
// applies its context too.
func TestMaxScopedContextUses_CompactionOfFullIRIKey(t *testing.T) {
	doc := scopedDoc(20, "https://ex.org/p")
	doc["@context"] = []interface{}{"https://www.w3.org/ns/credentials/v2", doc["@context"]}
	_, _, err := CompactedForms(doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxScopedContextUses: 10}})
	if !errors.Is(err, ErrTooManyScopedContextUses) {
		t.Fatalf("err = %v, want ErrTooManyScopedContextUses", err)
	}
}

// Every entry point that takes the limits enforces MaxValues on its input,
// and refuses a second limits value rather than dropping it.
func TestEntryPointLimits(t *testing.T) {
	doc := scopedDoc(10, "p")
	if _, err := CanonicalizeNQuads(doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: 5}}); !errors.Is(err, ErrTooManyValues) {
		t.Fatalf("MaxValues: err = %v, want ErrTooManyValues", err)
	}
	if _, err := ExpandJSONLD(doc, JSONLDOptions{}, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: 5}}); err == nil {
		t.Fatal("two limits values were accepted")
	}
}

// limitEntries are the entry points that count MaxValues on their input.
var limitEntries = map[string]func(map[string]interface{}, JSONLDOptions) error{
	"CheckJSONLDLimits": func(d map[string]interface{}, o JSONLDOptions) error { return CheckJSONLDLimits(d, o.JSONLDLimits) },
	"CanonicalizeDocument": func(d map[string]interface{}, l JSONLDOptions) error {
		_, err := CanonicalizeDocument(d, l)
		return err
	},
	"Canonicalize": func(d map[string]interface{}, l JSONLDOptions) error {
		_, err := Canonicalize(d, l)
		return err
	},
	"LegacyCanonicalizeDocument": func(d map[string]interface{}, l JSONLDOptions) error {
		_, err := LegacyCanonicalizeDocument(d, l)
		return err
	},
	"LegacyCanonicalize": func(d map[string]interface{}, l JSONLDOptions) error {
		_, err := LegacyCanonicalize(d, l)
		return err
	},
	"ExpandJSONLD": func(d map[string]interface{}, l JSONLDOptions) error {
		_, err := ExpandJSONLD(d, l)
		return err
	},
	"CompactedForms": func(d map[string]interface{}, l JSONLDOptions) error {
		_, _, err := CompactedForms(d, l)
		return err
	},
}

// Values inside a Go type encoding/json marshals count as the JSON json-gold
// reads them as.
func TestCheckJSONLDLimits_MaxValuesGoTyped(t *testing.T) {
	// 2 members, one of them an array of 3: 5 values. The types are terms of
	// the v2 context, so the entries that expand in safe mode accept the shape.
	newDoc := func() map[string]interface{} {
		return map[string]interface{}{
			"@context": "https://www.w3.org/ns/credentials/v2",
			"type":     []string{"VerifiableCredential", "VerifiablePresentation", "EnvelopedVerifiableCredential"},
		}
	}
	for name, entry := range limitEntries {
		t.Run(name, func(t *testing.T) {
			if err := entry(newDoc(), JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: 5}}); err != nil {
				t.Fatalf("at the limit: %v", err)
			}
			if err := entry(newDoc(), JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: 4}}); !errors.Is(err, ErrTooManyValues) {
				t.Fatalf("over the limit: err = %v, want ErrTooManyValues", err)
			}
		})
	}
}

// The legacy path counts the values the document holds, as CheckJSONLDLimits
// does, not the value objects it makes of numbers and booleans before
// json-gold reads them.
func TestCanonicalizeDocument_MaxValuesCountsTheDocument(t *testing.T) {
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(`{"@context":"https://www.w3.org/ns/credentials/v2","n":[1,2,3,4,5,6,7,8,9,10],"b":true}`), &decoded); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		doc    map[string]interface{}
		values int
	}{
		// @context, n and its 10 numbers, b.
		{"decoded numbers", decoded, 13},
		// @context, n and its 100 numbers.
		{"Go-typed numbers", map[string]interface{}{"@context": "https://www.w3.org/ns/credentials/v2", "n": make([]int, 100)}, 102},
		// The legacy path writes NaN as a string; the count reads no number.
		{"NaN", map[string]interface{}{"@context": "https://www.w3.org/ns/credentials/v2", "n": math.NaN()}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, err := CanonicalizeDocument(tc.doc)
			if err != nil {
				t.Fatalf("no limits: %v", err)
			}
			got, err := CanonicalizeDocument(tc.doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: tc.values}})
			if err != nil {
				t.Fatalf("at the limit: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("limits changed the output")
			}
			if _, err := CanonicalizeDocument(tc.doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: tc.values - 1}}); !errors.Is(err, ErrTooManyValues) {
				t.Fatalf("over the limit: err = %v, want ErrTooManyValues", err)
			}
			if err := CheckJSONLDLimits(tc.doc, JSONLDLimits{MaxValues: tc.values}); err != nil {
				t.Fatalf("CheckJSONLDLimits at the limit: %v", err)
			}
		})
	}
}

// MaxValues and MaxPathBytes are counted before the document is converted or
// copied, and the count stops at the limit, so a document that contains itself
// is refused by the limit on every entry instead of walked.
func TestLimits_CountedBeforeConversion(t *testing.T) {
	for name, entry := range limitEntries {
		t.Run(name, func(t *testing.T) {
			for _, member := range []string{"", "@nest", "an array"} {
				doc := map[string]interface{}{"@context": "https://www.w3.org/ns/credentials/v2", "type": "VerifiableCredential"}
				doc[member] = doc
				if member == "an array" {
					array := make([]interface{}, 1)
					array[0], doc[member] = array, array
				}
				if err := entry(doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxValues: 10}}); !errors.Is(err, ErrTooManyValues) {
					t.Errorf("%q: err = %v, want ErrTooManyValues", member, err)
				}
				if err := entry(doc, JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxPathBytes: 100}}); !errors.Is(err, ErrPathsTooLong) {
					t.Errorf("%q: err = %v, want ErrPathsTooLong", member, err)
				}
			}
		})
	}
}

// A value encoding/json cannot read is an error, wherever the count meets it.
func TestCheckJSONLDLimits_MaxPathBytesNotJSON(t *testing.T) {
	for name, doc := range map[string]map[string]interface{}{
		"a value":        {"a": func() {}},
		"an id":          {"id": func() {}},
		"@nest":          {"@nest": func() {}},
		"in @nest":       {"@nest": []interface{}{func() {}}},
		"an id in @nest": {"@nest": map[string]interface{}{"@id": func() {}}},
	} {
		if err := CheckJSONLDLimits(doc, JSONLDLimits{MaxPathBytes: 1000}); err == nil || errors.Is(err, ErrPathsTooLong) {
			t.Errorf("%s: err = %v, want the conversion error", name, err)
		}
	}
}

// An id counts for every value of its node under each name a context can give
// "@id" or "@nest", the contexts a loader returns included. Without the count,
// expansion reads the id, so the names are what JSON-LD takes them for.
func TestMaxPathBytes_OtherNamesForIDAndNest(t *testing.T) {
	const url, v2 = "https://example.org/names", "https://www.w3.org/ns/credentials/v2"
	id := "urn:x:" + strings.Repeat("a", 5000)
	under := func(name string) map[string]interface{} {
		return map[string]interface{}{name: map[string]interface{}{"@id": id}}
	}
	type object = map[string]interface{}
	for name, c := range map[string]struct {
		context interface{}
		loaded  string // what the loader returns for url
		members map[string]interface{}
	}{
		"@id":                         {object{"uri": "@id"}, "", object{"uri": id}},
		"@id as an object":            {object{"uri": object{"@id": "@id"}}, "", object{"uri": id}},
		"@id as Go wrote it":          {[]map[string]string{{"uri": "@id"}}, "", object{"uri": id}},
		"@id by a chain":              {object{"uri": "b", "b": "c", "c": "@id"}, "", object{"uri": id}},
		"@id by the bundled id":       {[]interface{}{v2, object{"uri": "id"}}, "", object{"uri": id}},
		"@nest":                       {object{"in": "@nest"}, "", under("in")},
		"@nest by a chain":            {object{"in": "b", "b": "@nest"}, "", under("in")},
		"@nest by @vocab":             {object{"@vocab": "@"}, "", under("nest")},
		"@nest by @vocab, a chain":    {object{"@vocab": "@", "in": "nest"}, "", under("in")},
		"@nest by two of @vocab":      {[]interface{}{object{"@vocab": "@"}, object{"@vocab": "ne"}}, "", under("st")},
		"@vocab is @id":               {object{"@vocab": "@id"}, "", object{"": id}},
		"@vocab is @nest":             {object{"@vocab": "@nest"}, "", under("")},
		"@vocab is @id, an empty IRI": {object{"@vocab": "@id", "uri": ""}, "", object{"uri": id}},
		"a colon":                     {object{":": "@id", "uri": ":"}, "", object{"uri": id}},
		"a prefix alone":              {object{"a": "@id", "a:": "a:"}, "", object{"a:": id}},
		"the term @":                  {object{"@": "@id"}, "", object{"@": id}},
		"@id in @nest":                {object{"in": "@nest", "uri": "@id"}, "", object{"in": object{"in": object{"uri": id}}}},
		"a scoped context":            {object{"q": object{"@id": "x:q", "@context": object{"uri": "@id"}}}, "", object{"q": object{"uri": id}}},
		"the prefix @ for @id":        {object{"@vocab": "", "@": object{"@id": "@", "@prefix": true}, "uri": "@:id"}, "", object{"uri": id}},
		"the prefix @ for @nest":      {object{"@vocab": "", "@": object{"@id": "@", "@prefix": true}}, "", under("@:nest")},
		"a loaded term @":             {url, `{"@": "@id"}`, object{"@": id}},
		"loaded @id":                  {url, `{"uri": "@id"}`, object{"uri": id}},
		"loaded @nest":                {url, `{"in": "@nest"}`, under("in")},
		"loaded @vocab":               {url, `{"@vocab": "@"}`, under("nest")},
		"a chain into a loaded one":   {[]interface{}{url, object{"uri": "b"}}, `{"b": "@id"}`, object{"uri": id}},
		"a chain out of a loaded one": {[]interface{}{object{"b": "@id"}, url}, `{"uri": "b"}`, object{"uri": id}},
	} {
		t.Run(name, func(t *testing.T) {
			node := c.members
			if q, ok := c.members["q"].(map[string]interface{}); ok {
				node = q
			}
			for i := range 100 {
				node[fmt.Sprintf("x:p%d", i)] = "v"
			}
			c.members["@context"] = c.context
			o := JSONLDOptions{ContextLoader: func(_ context.Context, got string) ([]byte, error) {
				if got != url {
					return nil, fmt.Errorf("asked for %s", got)
				}
				return []byte(`{"@context":` + c.loaded + `}`), nil
			}}
			expanded, err := ExpandJSONLD(c.members, o)
			if err != nil {
				t.Fatalf("no limit: %v", err)
			}
			if raw, _ := json.Marshal(expanded); !strings.Contains(string(raw), `"@id":"`+id+`"`) {
				t.Fatalf("not read as an id: %.200s", raw)
			}
			// The id for each of 100 values is 500,000 bytes, everything else under 10,000.
			o.MaxPathBytes = 400_000
			for entry, call := range map[string]func() error{
				"ExpandJSONLD":               func() error { _, err := ExpandJSONLD(c.members, o); return err },
				"Canonicalize":               func() error { _, err := Canonicalize(c.members, o); return err },
				"LegacyCanonicalizeDocument": func() error { _, err := LegacyCanonicalizeDocument(c.members, o); return err },
			} {
				err := call()
				if !errors.Is(err, ErrPathsTooLong) || errors.Is(err, ErrContextLoad) || strings.Contains(err.Error(), "loading") {
					t.Errorf("%s: err = %v, want ErrPathsTooLong alone", entry, err)
				}
			}
			o.MaxPathBytes = 600_000
			if _, err := ExpandJSONLD(c.members, o); err != nil {
				t.Errorf("under the limit: %v", err)
			}
		})
	}
}

// ToNQuads applies the scoped-context limit like the other entries.
func TestMaxScopedContextUses_ToNQuads(t *testing.T) {
	limits := JSONLDOptions{JSONLDLimits: JSONLDLimits{MaxScopedContextUses: 10}}
	if _, err := ToNQuads(scopedDoc(8, "p"), limits); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	if _, err := ToNQuads(scopedDoc(9, "p"), limits); !errors.Is(err, ErrTooManyScopedContextUses) {
		t.Fatalf("over the limit: err = %v, want ErrTooManyScopedContextUses", err)
	}
}

// The path of a value is the names it is under and the ids of the objects
// around it, and one byte more.
func TestCheckJSONLDLimits_MaxPathBytes(t *testing.T) {
	for name, c := range map[string]struct {
		doc  map[string]interface{}
		want int
	}{
		"members":               {map[string]interface{}{"a": "x", "bcd": 1.0}, 2 + 4},
		"an array":              {map[string]interface{}{"ab": []interface{}{"x", "y"}}, 3 + 3 + 3},
		"a nested object":       {map[string]interface{}{"ab": map[string]interface{}{"c": "x"}}, 3 + 4},
		"an id":                 {map[string]interface{}{"id": "urn:x", "a": "x"}, (6 + 2) + (6 + 1)},
		"an id as @id":          {map[string]interface{}{"@id": "urn:x", "a": "x"}, (6 + 3) + (6 + 1)},
		"an id further up":      {map[string]interface{}{"id": "urn:x", "a": map[string]interface{}{"id": "urn:yz", "b": "x"}}, 8 + 7 + (7 + 6 + 2) + (7 + 6 + 1)},
		"an array of Go's":      {map[string]interface{}{"ab": []string{"x", "y"}}, 3 + 3 + 3},
		"an id not a string":    {map[string]interface{}{"id": 5.0}, 3},
		"an id of a named type": {map[string]interface{}{"id": iriString("urn:x")}, 6 + 2},
		"an object in an array": {map[string]interface{}{"id": "urn:x", "ab": []interface{}{map[string]interface{}{"c": "x"}}}, (6 + 2) + (6 + 2) + (6 + 2) + (6 + 2 + 1)},
		"an id under @nest":     {map[string]interface{}{"@nest": map[string]interface{}{"id": "urn:x"}, "a": "x"}, (6 + 5) + (6 + 5 + 2) + (6 + 1)},
		"ids under @nest, in arrays and deeper": {map[string]interface{}{"a": "x", "@nest": []interface{}{
			map[string]interface{}{"@id": "urn:x"},
			map[string]string{"id": "urn:y"},
			map[string]interface{}{"@nest": []map[string]string{{"id": "urn:z"}}},
		}}, (16 + 1) + (16+5)*4 + (16 + 5 + 3) + (16 + 5 + 2) + (16+5+5)*2 + (16 + 5 + 5 + 2)},
		// "@context" is 8 bytes long, "@type" 5, "@language" 9, "@index" 6.
		"a term with a datatype": {map[string]interface{}{"@context": map[string]interface{}{"a": map[string]interface{}{"@type": "x:type"}}, "a": []interface{}{"v", "w"}, "b": "v"},
			9 + 10 + 15 + (1+1+6)*3 + 2},
		"a term with a language and an index": {map[string]interface{}{"@context": map[string]interface{}{"a": map[string]interface{}{"@language": "vi", "@index": "x:i"}}, "a": "v"},
			9 + 10 + 19 + 16 + (1 + 1 + 5)},
		"a datatype above a map": {map[string]interface{}{"@context": map[string]interface{}{"a": map[string]interface{}{"@type": "x:type"}}, "a": map[string]interface{}{"k": "v"}},
			9 + 10 + 15 + 8 + 9},
		"the longest of two definitions, one scoped": {map[string]interface{}{"@context": []interface{}{
			"https://example.org/context",
			map[string]interface{}{"a": map[string]interface{}{"@type": "@id"}},
			map[string]interface{}{"b": map[string]interface{}{"@context": map[string]string{"c": "x:c"}}, "a": map[string]interface{}{"@context": map[string]interface{}{"a": map[string]string{"@type": "x:type"}}}},
		}, "a": "v"}, 9 + 9*3 + 10 + 15 + 10 + 18 + 19 + 10 + 18 + 19 + 24 + (1 + 1 + 6)},
		"the longest of two definitions, the first": {map[string]interface{}{"@context": []interface{}{map[string]map[string]string{"a": {"@type": "x:type"}}, map[string]map[string]string{"a": {"@type": "@id"}}}, "a": "v"},
			9 + 9*2 + 10*2 + 15*2 + (1 + 1 + 6)},
		"contexts as Go wrote them": {map[string]interface{}{"@context": []map[string]interface{}{{"a": map[string]interface{}{"@type": "x:type"}}}, "a": "v"},
			9 + 9 + 10 + 15 + (1 + 1 + 6)},
		// "a" counts 1 + the 2 of "ix" + the 6 of the datatype of "ix".
		"the property an index names": {map[string]interface{}{"@context": []interface{}{map[string]interface{}{"a": map[string]interface{}{"@index": "ix"}}, map[string]interface{}{"ix": map[string]interface{}{"@type": "x:type"}, "iy": map[string]interface{}{"@type": "y:t"}}, map[string]interface{}{"a": map[string]interface{}{"@index": "iy"}}}, "a": map[string]interface{}{"k": "v"}},
			9 + 9*3 + 10 + 16 + 11 + 16 + 11 + 16 + 10 + 16 + (1 + 1 + 2 + 6) + (10 + 1)},
		// Each counts 1 + the 2 of the name it gives + the 6 or 3 of its own datatype + that of the other.
		"two indexes that name each other": {map[string]interface{}{"@context": map[string]interface{}{"ax": map[string]interface{}{"@index": "bx", "@type": "x:type"}, "bx": map[string]interface{}{"@index": "ax", "@type": "y:t"}}, "ax": "v", "bx": "v"},
			9 + 11*2 + 17 + 16 + 17 + 16 + (3 + 8 + 5) + (3 + 5 + 8)},
		"a datatype of a named type": {map[string]interface{}{"@context": map[string]interface{}{"a": map[string]interface{}{"@type": iriString("x:type")}}, "a": "v"},
			9 + 10 + 15 + (1 + 1 + 6)},
		"another name for @id": {map[string]interface{}{"@context": map[string]interface{}{"uri": "@id"}, "uri": "urn:x", "a": "x"},
			(6 + 8) + (6 + 8 + 3) + (6 + 3) + (6 + 1)},
		// JSON-LD ignores a name in the form of a keyword, so it gives no id.
		"no other name for @id": {map[string]interface{}{"@context": map[string]interface{}{"@note": "@id"}, "@note": "urn:x", "a": "x"},
			(8 + 1) + (8 + 5 + 1) + (5 + 1) + (1 + 1)},
		"another name for @nest": {map[string]interface{}{"@context": map[string]interface{}{"in": "@nest"}, "in": map[string]interface{}{"id": "urn:x"}, "a": "x"},
			(6 + 8) + (6 + 8 + 2) + (6 + 2) + (6 + 2 + 2) + (6 + 1)},
		"an id in a context": {map[string]interface{}{"@context": map[string]interface{}{"a": map[string]interface{}{"@id": "x:a"}}}, 9 + 10 + 13},
		"a type and a language that are no text": {map[string]interface{}{"@context": map[string]interface{}{"a": map[string]interface{}{"@type": 5.0, "@language": nil}}, "a": "v"},
			9 + 10 + 15 + 19 + 2},
	} {
		t.Run(name, func(t *testing.T) {
			if err := CheckJSONLDLimits(c.doc, JSONLDLimits{MaxPathBytes: c.want}); err != nil {
				t.Errorf("at the limit: %v", err)
			}
			if err := CheckJSONLDLimits(c.doc, JSONLDLimits{MaxPathBytes: c.want - 1}); !errors.Is(err, ErrPathsTooLong) {
				t.Errorf("over the limit: err = %v, want ErrPathsTooLong", err)
			}
		})
	}
}

// However a long name or id comes to stand over many values, the canonical form
// is no longer than the paths and the document together. A value that takes two
// statements, as in a @list or a @type map, can make it about twice that.
func TestMaxPathBytes_BoundsTheCanonicalForm(t *testing.T) {
	const size, n = 5000, 200
	long, id := strings.Repeat("a", size), "urn:x:"+strings.Repeat("a", size)
	values, nodes, members, indexed := []interface{}{}, []interface{}{}, map[string]interface{}{}, map[string]interface{}{}
	for i := range n {
		values = append(values, fmt.Sprint(i))
		nodes = append(nodes, map[string]interface{}{"p": fmt.Sprint(i)})
		members[fmt.Sprintf("m%d", i)] = "v"
		indexed[fmt.Sprintf("i%d", i)] = map[string]interface{}{"p": "v"}
	}
	for name, body := range map[string]map[string]interface{}{
		"a name over values":      {long: values},
		"a name over @set":        {long: map[string]interface{}{"@set": values}},
		"a name over nodes":       {long: nodes},
		"an id over values":       {"@id": id, "p": values},
		"an id over types":        {"@id": id, "@type": values},
		"an id over @nest":        {"@id": id, "@nest": map[string]interface{}{"@nest": members}},
		"an id in @nest":          {"@nest": map[string]interface{}{"@nest": []interface{}{map[string]interface{}{"@id": id}}}, "p": values},
		"a graph's name in @nest": {"@nest": map[string]interface{}{"@id": id}, "@graph": nodes},
		"an id over a language":   {"@id": id, "lang": map[string]interface{}{"en": values}},
		"an id over a graph":      {"@id": id, "@graph": nodes},
		"an id over @reverse":     {"@id": id, "@reverse": map[string]interface{}{"p": nodes}},
		"an id as a key":          {"byId": map[string]interface{}{id: members}},
		"a graph's name as a key": {"graphs": map[string]interface{}{id: nodes}},
		"a type over an index":    {"byIndex": indexed},
	} {
		t.Run(name, func(t *testing.T) {
			body["@context"] = map[string]interface{}{
				"@vocab":  "https://example.org/",
				"lang":    map[string]interface{}{"@id": "https://example.org/lang", "@container": "@language"},
				"byId":    map[string]interface{}{"@id": "https://example.org/byId", "@container": "@id"},
				"graphs":  map[string]interface{}{"@id": "https://example.org/graphs", "@container": []interface{}{"@graph", "@id"}},
				"byIndex": map[string]interface{}{"@id": "https://example.org/byIndex", "@container": "@index", "@index": "key"},
				"key":     map[string]interface{}{"@id": "https://example.org/key", "@type": id},
			}
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			canonical, err := Canonicalize(body)
			if err != nil {
				t.Fatal(err)
			}
			if len(canonical) < size*n {
				t.Fatalf("the canonical form has %d bytes: the name is not written for each value", len(canonical))
			}
			// 200 bytes a value for the IRIs of this context and rdf:type.
			limit := len(canonical) - len(raw) - 200*2*n
			if err := CheckJSONLDLimits(body, JSONLDLimits{MaxPathBytes: limit}); !errors.Is(err, ErrPathsTooLong) {
				t.Errorf("err = %v, want ErrPathsTooLong at a limit of %d for a canonical form of %d", err, limit, len(canonical))
			}
		})
	}
}
