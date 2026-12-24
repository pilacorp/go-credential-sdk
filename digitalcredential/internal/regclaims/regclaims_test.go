package regclaims

import (
	"strings"
	"testing"
)

// RFC 7519 §2, §4.1.1, §4.1.2, §4.1.3, §4.1.7: iss and sub are a StringOrURI, aud
// one or an array of them, jti a string; all are OPTIONAL.
func TestCheck(t *testing.T) {
	for name, claims := range map[string]map[string]any{
		"none present": {"vct": 7},
		"names":        {"iss": "issuer", "sub": "user-42", "aud": "verifier", "jti": "a:b c"},
		"URIs":         {"iss": "https://a.example", "sub": "did:example:123", "aud": []any{"urn:example:v", "verifier"}},
		"empty":        {"iss": "", "sub": "", "aud": "", "jti": ""},
		"aud empty":    {"aud": []any{}},
	} {
		if err := Check(claims); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	const secret = "s3cret:not a URI"
	for name, claims := range map[string]map[string]any{
		"iss": {"iss": secret},
		"sub": {"sub": secret},
		"aud": {"aud": []any{"verifier", secret}},
		"jti": {"jti": []any{secret}},
	} {
		if err := Check(claims); err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: %v; want an error that names the claim and not its value", name, err)
		}
	}
	for _, name := range []string{"iss", "sub", "aud", "jti"} {
		for _, v := range []any{nil, true, map[string]any{}, []any{1}} {
			if err := Check(map[string]any{name: v}); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s %v: %v; want an error", name, v, err)
			}
		}
	}
	if err := Check(map[string]any{"aud": secret}); err == nil {
		t.Error("aud, a string that is no StringOrURI: accepted")
	}
	// §4.1.3 allows two shapes, and the text says both.
	if err := Check(map[string]any{"aud": 7}); err == nil || !strings.Contains(err.Error(), "a string or an array of strings") {
		t.Errorf("aud a number: %v; want both shapes named", err)
	}
}
