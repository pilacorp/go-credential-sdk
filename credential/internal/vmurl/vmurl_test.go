package vmurl

import "testing"

func TestDocument(t *testing.T) {
	for _, tc := range []struct {
		url, want string
		ok        bool
	}{
		{"did:example:a#key-1", "did:example:a", true},
		{"https://university.example/issuers/565049#key-123", "https://university.example/issuers/565049", true},
		{"https://b.example/7?v=1#key-1", "https://b.example/7?v=1", true},
		{"did:example:a#k#k", "did:example:a", true},
		{"did:#k", "did:", true},                                                                             // no DID, but the document a caller asks for
		{"h2:a#k", "h2:a", true}, {"Coap+TCP:a#k", "Coap+TCP:a", true}, {"z39.50-s:a#k", "z39.50-s:a", true}, // RFC 3986 §3.1
		// Not valid URL strings (URL Standard §4.3, §4.4): no host, no "//", no port number, a space, a second "#".
		{"https://", "", false}, {"https:///#k", "", false}, {"http:a/b#k", "", false}, {"https://b.example:bad/1", "", false}, {"https://b.example:bad/1#k", "", false},
		{"https://b.example/a b", "", false}, {"https://b.example/7#a b", "", false}, {"https://b.example/7#k#k", "", false}, {"did:example:a/a b", "", false},
		{"https://b.example:443/1", "", true}, {"http://localhost:8080/1#k", "http://localhost:8080/1", true},
		{"did:example:a#a b", "did:example:a", true}, // every release took this one
		// The kid of VC-JOSE-COSE §4.2 has no fragment.
		{"https://university.example/issuers/565049/keys/urn:ietf:params:oauth:jwk-thumbprint:sha-256:NzbL", "", true},
		{"did:example:a", "", true},
		{"", "", false}, {"key-1", "", false}, {"#key-1", "", false}, {"/keys/1#k", "", false}, {"//b.example#k", "", false},
		{":a#k", "", false}, {"did:", "", false}, {"-a:b#k", "", false}, {"a_b:c#k", "", false}, {"1a:b#k", "", false}, {" did:example:a#k", "", false}, {"keys/a:b#k", "", false}, {"a#b:c", "", false},
	} {
		got, err := Document(tc.url)
		if got != tc.want || (err == nil) != tc.ok {
			t.Errorf("Document(%q) = %q, %v; want %q, ok %v", tc.url, got, err, tc.want, tc.ok)
		}
	}
}

// The segment examples come from RFC 3986 §§5.4.1 and 5.4.2. For a DID,
// §5.2.3 places the segment under the authority (DID Core §3.2.2).
func TestBase(t *testing.T) {
	const base, did = "http://a/b/c/d;p?q", "did:example:a"
	for _, tc := range []struct{ document, ref, want string }{
		{base, "g", "http://a/b/c/g"}, {base, "g.", "http://a/b/c/g."}, {base, ".g", "http://a/b/c/.g"}, {base, "g..", "http://a/b/c/g.."}, {base, "..g", "http://a/b/c/..g"},
		{base, "#s", "http://a/b/c/d;p?q#s"}, {base, "aZ09-._~", "http://a/b/c/aZ09-._~"}, {"http://a", "g", "http://a/g"}, {"http://a?q=/x/y", "g", "http://a/g"}, {"http://a/", "g", "http://a/g"},
		{"http://a//b", "g", "http://a//g"}, {"http://a/b/", "g", "http://a/b/g"}, {"HTTPS://Uni.example/i/1", "g", "HTTPS://Uni.example/i/g"},
		{did, "key-1", did + "/key-1"}, {did, "#key-1", did + "#key-1"}, {did, "#", did + "#"}, {did + "?v=1", "#k", did + "?v=1#k"},

		{base, "", ""}, {base, ".", "."}, {base, "..", ".."}, {base, "./g", "./g"}, {base, "g/", "g/"}, {base, "/g", "/g"}, {base, "//g", "//g"}, {base, "?y", "?y"}, {base, "g?y", "g?y"},
		{base, "g#s", "g#s"}, {base, ";x", ";x"}, {base, "g:h", "g:h"}, {did, "a%2Fb", "a%2Fb"}, {did, "a/../b", "a/../b"}, {did, "khóa", "khóa"}, {did, "a b", "a b"},
		{did, "did:example:b#k", "did:example:b#k"}, {base, "http://a/b/c/g", "http://a/b/c/g"},

		{"", "g", "g"}, {"g", "g", "g"}, {"urn:x", "g", "g"}, {"did:", "g", "g"}, {"DID:example:a", "g", "g"}, {"did://a", "g", "g"}, {"http:///b", "g", "g"}, {"://a/b", "g", "g"}, {"1http://a/b", "g", "g"},
		{did + "/x", "g", "g"}, {did + "?v=1", "g", "g"}, {did + "#f", "g", "g"}, {"http://a/b#f", "g", "g"},
		{`https://a/b/c\d`, "g", "g"}, {`https://a/b\..\c\d`, "g", "g"}, {`https://a\b/c`, "g", "g"},
		{`https://a/b/c\d`, "#k", `https://a/b/c\d#k`}, {`https://a/b/c?q=\d`, "g", "https://a/b/g"},
		{"https://a/b/c%5Cd", "g", "https://a/b/g"},
		{"http://a/./b", "g", "g"}, {"http://a/../b", "g", "g"}, {"http://a/b/..", "g", "g"}, {"http://a/b/.", "g", "g"}, {"http://a/..", "g", "g"},
	} {
		b := At(tc.document)
		if got := b.Resolve(tc.ref); got != tc.want {
			t.Errorf("At(%q).Resolve(%q) = %q, want %q", tc.document, tc.ref, got, tc.want)
		}
		for _, url := range []string{tc.want, tc.want + "x", "x" + tc.want, tc.document + tc.ref, tc.document + "/" + tc.ref, tc.ref} {
			if got := b.Is(tc.ref, url); got != (url == tc.want) {
				t.Errorf("At(%q).Is(%q, %q) = %v, Resolve gives %q", tc.document, tc.ref, url, got, tc.want)
			}
		}
	}
}
