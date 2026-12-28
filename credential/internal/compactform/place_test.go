package compactform

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// undefinedTerm is the @vocab of undefined-terms/v2. The known form names a
// term of an own context under it, so the walks compare its value.
const undefinedTerm = "https://www.w3.org/ns/credentials/undefined-term#"

func TestPlace_String(t *testing.T) {
	for want, p := range map[string]*place{
		"":            document,
		"a":           document.member("a"),
		"a.b":         document.member("a").member("b"),
		"a[0].b":      document.member("a").element(0).member("b"),
		"a[2][10].b":  document.member("a").element(2).element(10).member("b"),
		"[1].a":       document.element(1).member("a"),
		"b":           document.member("").member("b"),
		"a..b":        document.member("a").member("").member("b"),
		"a.b.c[0].d]": document.member("a.b").member("c[0]").member("d]"),
	} {
		if got := p.String(); got != want {
			t.Errorf("String() = %q, want %q", got, want)
		}
	}
}

// The error names the value below the root by its path.
func TestCheck_ErrorNamesThePath(t *testing.T) {
	iri := "https://www.w3.org/2018/credentials#validUntil"
	for want, about := range map[string]interface{}{
		"about.b[1].c[1]": object{"b": []interface{}{"x", object{"c": []interface{}{"y", nil}}}},
		"about.b[1]." + iri: object{"b": []interface{}{object{"c": "x"},
			object{iri: "2030-01-01T00:00:00Z"}}},
		// A JSON literal of one element is refused.
		"about.b[1].json":       object{"b": []interface{}{object{"c": "x"}, object{"json": []interface{}{"x"}}}},
		"about.byId.urn:x.json": object{"byId": object{"urn:x": object{"json": []interface{}{"x"}}}},
	} {
		err := Check(object{
			"@context": []interface{}{"https://www.w3.org/ns/credentials/v2", object{
				"json": object{"@id": undefinedTerm + "json", "@type": "@json"},
				"byId": object{"@id": undefinedTerm + "byId", "@container": "@id"},
			}, "https://www.w3.org/ns/credentials/undefined-terms/v2"},
			"type":  "VerifiableCredential",
			"about": about,
		}, Rules{NamedVCDMTerms: true}, processor.JSONLDOptions{})
		if err == nil || !strings.HasSuffix(err.Error(), fmt.Sprintf("%q", want)) {
			t.Errorf("err = %v, want it to end in %q", err, want)
		}
	}
}

// The walks do not copy the names on the way to a value for every value below
// them: a document four times as large takes about four times the memory. Each
// document has a long path and many small values under it. The shapes are those
// whose cost is in the walks, not in the JSON-LD expansion before them.
func TestCheck_MemoryGrowsWithTheDocument(t *testing.T) {
	small := func(n int) (members object, values []interface{}) {
		members = object{}
		for i := range n {
			members[fmt.Sprintf("m%d", i)] = "v"
			values = append(values, fmt.Sprint(i))
		}
		return members, values
	}
	shapes := map[string]func(size int) object{
		"members": func(size int) object {
			members, _ := small(size / 50)
			return object{strings.Repeat("a", size): members}
		},
		"array": func(size int) object {
			_, values := small(size / 50)
			return object{strings.Repeat("a", size): values}
		},
		"id map": func(size int) object {
			members, values := small(size / 50)
			nodes := object{"urn:example:" + strings.Repeat("a", size): members}
			for _, v := range values {
				nodes["urn:example:"+v.(string)] = object{"m": "v"}
			}
			return object{strings.Repeat("a", size): object{"byId": nodes}}
		},
		"language map": func(size int) object {
			_, values := small(size / 50)
			return object{"texts": object{"en-" + strings.Repeat("a", size): values}}
		},
		"nested": func(size int) object {
			var v interface{} = "v"
			for range size / 100 {
				v = object{strings.Repeat("a", 100): v, "b": []interface{}{"x", "y"}}
			}
			return object{"about": v}
		},
	}
	defaulted := map[string][]string{"": {"expirationDate"}}
	credential := Rules{Single: []string{"issuer"}, Nodes: []string{"credentialSubject"}, Read: []string{"credentialSubject"}, NamedVCDMTerms: true, Defaulted: defaulted}
	presentation := Rules{Nodes: []string{"holder"}, Counts: []string{"verifiableCredential"}, Defaulted: defaulted}
	for name, shape := range shapes {
		for _, c := range []struct {
			name  string
			doc   func(size int) object
			rules Rules
		}{
			{"credential", func(size int) object {
				return object{"type": "VerifiableCredential", "issuer": "did:example:issuer", "credentialSubject": shape(size)}
			}, credential},
			{"presentation", func(size int) object {
				doc := shape(size)
				doc["type"], doc["holder"] = "VerifiablePresentation", "did:example:holder"
				return doc
			}, presentation},
		} {
			for checkName, check := range map[string]func(map[string]interface{}, Rules, processor.JSONLDOptions) error{
				"Check": Check, "CheckSigned": CheckSigned,
			} {
				t.Run(name+"/"+c.name+"/"+checkName, func(t *testing.T) {
					allocated := func(size int) uint64 {
						doc := c.doc(size)
						doc["id"] = "urn:example:document"
						doc["@context"] = []interface{}{
							"https://www.w3.org/ns/credentials/v2",
							object{
								"byId":  object{"@id": undefinedTerm + "byId", "@container": "@id"},
								"texts": object{"@id": undefinedTerm + "texts", "@container": "@language"},
							},
							"https://www.w3.org/ns/credentials/undefined-terms/v2",
						}
						var before, after runtime.MemStats
						runtime.ReadMemStats(&before)
						err := check(doc, c.rules, processor.JSONLDOptions{})
						runtime.ReadMemStats(&after)
						if err != nil {
							t.Fatal(err)
						}
						return after.TotalAlloc - before.TotalAlloc
					}
					allocated(100) // what is loaded once
					one, four := allocated(16_000), allocated(64_000)
					if four > 6*one {
						t.Errorf("%d kB allocated for a document, %d kB for one four times as large", one>>10, four>>10)
					}
				})
			}
		}
	}
}
