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
