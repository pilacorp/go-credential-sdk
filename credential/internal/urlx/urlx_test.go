package urlx_test

import (
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/internal/urlx"
)

// The URL Standard bounds no URL. Parse keeps the SDK's 8 KiB bound for the
// URLs it fetches or indexes; CheckAnyLength is for a member a data model
// only requires to be a URL. Both keep the authority bound, which is what
// keeps the parse linear.
func TestCheckAnyLength(t *testing.T) {
	long := "https://example.org/" + strings.Repeat("a", urlx.MaxBytes)
	if _, err := urlx.Parse(long, "id"); err == nil || !strings.Contains(err.Error(), "at most 8192") {
		t.Errorf("Parse = %v, want the URL refused for its length", err)
	}
	if err := urlx.CheckAnyLength(long, "id"); err != nil {
		t.Errorf("CheckAnyLength refused a long URL: %v", err)
	}

	for name, raw := range map[string]string{
		"no scheme":             "example.org/path",
		"authority past bound":  "https://" + strings.Repeat("a", 256) + "/",
		"userinfo past bound":   "https://" + strings.Repeat("@", 256) + "example.org/",
		"empty":                 "",
		"host with a bad label": "https://exa mple.org/",
		// The parser repairs these: none is a valid URL string (URL Standard, "URL writing").
		"space in the path":       "https://example.org/a b",
		"backslashes":             `https:\\example.org\a`,
		"space in an opaque path": "did:example:a b",
		"leading space":           " https://example.org/",
		"stray percent":           "https://example.org/a%zz",
		"credentials":             "https://user:pw@example.org/a",
	} {
		if err := urlx.CheckAnyLength(raw, "id"); err == nil || !strings.HasPrefix(err.Error(), "id ") {
			t.Errorf("%s: err = %v, want a refusal that names the member", name, err)
		}
	}
	for _, raw := range []string{
		"did:nda:testnet:0x8B3b1dee8e00cb95f8b2a1d1a9a7cb8fe7d490ce#key-1",
		"did:web:example.org%3A8443:users:1?versionId=2",
		"urn:uuid:58c08196-8b4c-4c3b-9a51-1a3c1a3a0b5e",
		"nda:uuid:58c08196-8b4c-4c3b-9a51-1a3c1a3a0b5e",
		"https://exämple.org/học-bạ?năm=2026#1",
		"data:application/vc+sd-jwt,eyJh.eyJp.c2ln~WyJz~",
	} {
		if err := urlx.CheckAnyLength(raw, "id"); err != nil {
			t.Errorf("%q refused: %v", raw, err)
		}
	}
}

// The URL Standard lists the URL code points (§4.3): each may stand in a path.
func TestCheckAnyLength_EveryURLCodePoint(t *testing.T) {
	codePoints := "ABCXYZabcxyz0189" + "!$&'()*+,-./:;=?@_~" + "\u00a0\u1ea1\uffef\U00010000\U0010fffd"
	for _, c := range codePoints {
		for _, raw := range []string{"https://example.org/a" + string(c) + "b", "urn:example:a" + string(c) + "b"} {
			if err := urlx.CheckAnyLength(raw, "id"); err != nil {
				t.Errorf("%+q refused: %v", raw, err)
			}
		}
	}
	for _, c := range " \"<>[]\\^`{|}\x01\x7f\u0080\ufdd0\uffff" {
		if err := urlx.CheckAnyLength("https://example.org/a"+string(c)+"b", "id"); err == nil {
			t.Errorf("U+%04X accepted in a path", c)
		}
	}
	// The error quotes the string of the document.
	if err := urlx.CheckAnyLength("https://example.org/a!b c", "id"); err == nil || !strings.Contains(err.Error(), "a!b c") || strings.Contains(err.Error(), "$") {
		t.Errorf("err = %v, want the string as the document holds it", err)
	}
}

// The parser quotes the string it was given, which a fetched document can hold.
func TestParse_TheErrorIsOneLine(t *testing.T) {
	_, err := urlx.Parse("a\nb\x1b[31m", "id")
	if err == nil || strings.ContainsAny(err.Error(), "\n\x1b") {
		t.Errorf("err = %q, want one line without control characters", err)
	}
}
