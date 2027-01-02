package urlref

import (
	"os"
	"testing"
)

// The examples of RFC 3986 §5.4, on the base URI it gives there. "http:g" is the answer for strict parsers.
func TestResolve_RFC3986Examples(t *testing.T) {
	base := At("http://a/b/c/d;p?q")
	for _, tc := range [][2]string{
		{"g:h", "g:h"}, {"g", "http://a/b/c/g"}, {"./g", "http://a/b/c/g"}, {"g/", "http://a/b/c/g/"}, {"/g", "http://a/g"}, {"//g", "http://g"},
		{"?y", "http://a/b/c/d;p?y"}, {"g?y", "http://a/b/c/g?y"}, {"#s", "http://a/b/c/d;p?q#s"}, {"g#s", "http://a/b/c/g#s"},
		{"g?y#s", "http://a/b/c/g?y#s"}, {";x", "http://a/b/c/;x"}, {"g;x", "http://a/b/c/g;x"}, {"g;x?y#s", "http://a/b/c/g;x?y#s"},
		{"", "http://a/b/c/d;p?q"}, {".", "http://a/b/c/"}, {"./", "http://a/b/c/"}, {"..", "http://a/b/"}, {"../", "http://a/b/"},
		{"../g", "http://a/b/g"}, {"../..", "http://a/"}, {"../../", "http://a/"}, {"../../g", "http://a/g"}, {"../../../g", "http://a/g"},
		{"../../../../g", "http://a/g"}, {"/./g", "http://a/g"}, {"/../g", "http://a/g"}, {"g.", "http://a/b/c/g."}, {".g", "http://a/b/c/.g"},
		{"g..", "http://a/b/c/g.."}, {"..g", "http://a/b/c/..g"}, {"./../g", "http://a/b/g"}, {"./g/.", "http://a/b/c/g/"}, {"g/./h", "http://a/b/c/g/h"},
		{"g/../h", "http://a/b/c/h"}, {"g;x=1/./y", "http://a/b/c/g;x=1/y"}, {"g;x=1/../y", "http://a/b/c/y"}, {"g?y/./x", "http://a/b/c/g?y/./x"},
		{"g?y/../x", "http://a/b/c/g?y/../x"}, {"g#s/./x", "http://a/b/c/g#s/./x"}, {"g#s/../x", "http://a/b/c/g#s/../x"}, {"http:g", "http:g"},
	} {
		if got := base.Resolve(tc[0]); got != tc[1] {
			t.Errorf("%q = %q, want %q", tc[0], got, tc[1])
		}
	}
}

// oneURL holds, for the id of a document, texts that are one URL each, the first written in full. Worked by hand from
// RFC 3986 §5.2 and, for a DID, whose method and id are the authority and whose path is empty, DID Core 1.0 §3.2.2.
var oneURL = []struct {
	document string
	urls     [][]string
}{
	{"did:example:s", [][]string{
		{"did:example:s", ""},
		{"did:example:s#k", "#k", "//example:s#k"},
		{"did:example:s#a/../k", "#a/../k"},
		{"did:example:s/k", "k", "./k", "/k", "../k", "a/../k", "/a/../k", "//example:s/k", "did:example:s/./k", "did:example:s/a/../k"},
		{"did:example:s/k/", "k/", "k/.", "k/a/.."},
		{"did:example:s/#k", "/#k", ".#k", "./#k"},
		{"did:example:s/b#k", "b#k", "./b#k", "/b#k"},
		{"did:example:s?v=1#k", "?v=1#k"},
		{"did:example:o#k", "//example:o#k"},
		{"did:example:sk"}, {"did:example:s#K", "#K"}, {"did:example:s#%6B", "#%6B"}, {"did://example:s#k"}, {"urn:example:k"}, {"did:example:s/a:k", "./a:k"}, {"a:k"},
	}},
	{"did:example:s?v=1", [][]string{{"did:example:s?v=1#k", "#k", "?v=1#k"}, {"did:example:s/k", "k"}}},
	{"https://h.example/a/1", [][]string{
		{"https://h.example/a/1#k", "#k", "1#k", "./1#k", "/a/1#k", "../a/1#k", "b/../1#k", "//h.example/a/1#k", "https://h.example/a/./1#k"},
		{"https://h.example/a/k", "k", "/a/k", "../a/k"},
		{"https://h.example/k", "../k", "/k", "../../k", "/../k"},
		{"https://h.example/a/12#k", "12#k"}, {"HTTPS://h.example/a/1#k"},
	}},
	{"https://h.example", [][]string{{"https://h.example#k", "#k"}, {"https://h.example/k", "k", "/k", "../k"}}},
	// The document's id has dot segments itself, so what names the document is written in two ways at least.
	{"https://h.example/a/../b", [][]string{{"https://h.example/a/../b#k", "#k", "https://h.example/b#k", "b#k", "/b#k"}, {"https://h.example/a/../k", "k", "https://h.example/k"}}},
	// No authority, so the path may start without "/" (RFC 3986 §3.3).
	{"http:a/b", [][]string{{"http:a/b#k", "#k", "b#k", "./b#k"}, {"http:a/k", "k"}, {"http:/k", "../k", "/k", "http:a/../k"}}},
	{"http:a/../b", [][]string{{"http:a/../b#k", "#k", "http:/b#k", "b#k", "/b#k"}}},
	{"urn:a", [][]string{{"urn:a#k", "#k", "a#k", "./a#k"}, {"urn:k", "k", "../k"}, {"urn:/k", "/k", "a/../k"}}},
}

func TestID_OneForEachURL(t *testing.T) {
	for _, tc := range oneURL {
		base := At(tc.document)
		seen := map[ID]string{}
		for _, texts := range tc.urls {
			id := base.ID(texts[0])
			if other, taken := seen[id]; taken {
				t.Errorf("in %q, %q has the ID of %q", tc.document, texts[0], other)
			}
			seen[id] = texts[0]
			for _, text := range texts {
				if got := base.ID(text); got != id {
					t.Errorf("in %q, %q and %q have two IDs", tc.document, text, texts[0])
				}
				if got := base.ID(base.Resolve(text)); got != id {
					t.Errorf("in %q, %q resolves to %q, which has another ID", tc.document, text, base.Resolve(text))
				}
			}
		}
	}
}

// What names the document starts as the document writes its id, so that CID 1.0 §3.3 can compare the two.
func TestResolve_KeepsTheIDOfTheDocument(t *testing.T) {
	for document, ref := range map[string]string{"did:example:s": "//example:s#k", "https://h.example/a/../b": "https://h.example/b#k", "http:a/../b": "/b#k", "did:example:s?v=1": "?v=1#k"} {
		if got := At(document).Resolve(ref); got != document+"#k" {
			t.Errorf("in %q, %q = %q, want %q", document, ref, got, document+"#k")
		}
	}
}

func TestFragment(t *testing.T) {
	for ref, want := range map[string]string{"#k": "#k", "did:example:s#k": "#k", "//example:s#k": "#k", "": "", "#": "", "k": "", "k#k": "", "?v#k": "", "did:example:sk#k": "", "did:example:o#k": ""} {
		base := At("did:example:s")
		if got, ok := base.ID(ref).Fragment(); ok != (want != "") || ok && got != want {
			t.Errorf("Fragment of %q = %q, %v; want %q", ref, got, ok, want)
		}
	}
}

// The module digitalcredential holds the same file.
func TestCopyInDigitalcredential(t *testing.T) {
	here, err := os.ReadFile("urlref.go")
	if err != nil {
		t.Fatal(err)
	}
	there, err := os.ReadFile("../../digitalcredential/internal/urlref/urlref.go")
	if err != nil {
		t.Fatal(err)
	}
	if string(here) != string(there) {
		t.Error("digitalcredential/internal/urlref/urlref.go differs: a fix goes into both")
	}
}
