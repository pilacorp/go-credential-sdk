package processor

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestValidateContext(t *testing.T) {
	const (
		v2       = "https://www.w3.org/ns/credentials/v2"
		examples = "https://www.w3.org/ns/credentials/examples/v2"
		other    = "https://issuer.example/contexts/v1"
	)
	inline := map[string]interface{}{"award": "https://issuer.example/award"}
	for _, tc := range []struct {
		name     string
		ctx      interface{}
		approved []interface{}
		ok       bool
	}{
		{"bundled contexts", []interface{}{v2, examples}, nil, true},
		{"one bundled context as a string", v2, nil, true},
		{"an inline context", []interface{}{v2, inline}, nil, false},
		{"a URL the SDK does not bundle", []interface{}{v2, other}, nil, false},
		{"approved as it is", []interface{}{v2, inline}, []interface{}{[]interface{}{v2, inline}}, true},
		{"approved as []string", []interface{}{v2, other}, []interface{}{[]string{v2, other}}, true},
		{"approved among others", []interface{}{v2, other}, []interface{}{[]string{v2}, []string{v2, other}}, true},
		{"approved in another order", []interface{}{other, v2}, []interface{}{[]string{v2, other}}, false},
		{"an approved context with a term added", []interface{}{v2, map[string]interface{}{
			"award": "https://issuer.example/award", "level": "https://issuer.example/grade"}},
			[]interface{}{[]interface{}{v2, inline}}, false},
		{"an approved context with one more entry", []interface{}{v2, other, examples}, []interface{}{[]string{v2, other}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateContext(tc.ctx, tc.approved)
			if tc.ok && err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if !tc.ok && !errors.Is(err, ErrUnknownContext) {
				t.Fatalf("err = %v, want ErrUnknownContext", err)
			}
		})
	}
}

// The error names the first entry the SDK does not bundle, cut short so that a
// large inline context does not fill the log, with the characters a log viewer
// would act on escaped.
func TestValidateContext_ErrorNamesTheEntry(t *testing.T) {
	big := map[string]interface{}{"term": "\u202e" + strings.Repeat("é", 500)}
	err := ValidateContext([]interface{}{"https://www.w3.org/ns/credentials/v2", big}, nil)
	if !errors.Is(err, ErrUnknownContext) {
		t.Fatalf("err = %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "entry 1 (") || !strings.Contains(msg, "...)") || len(msg) > 1024 {
		t.Fatalf("error text: %s", msg)
	}
	if !utf8.ValidString(msg) || strings.ContainsRune(msg, '\u202e') {
		t.Fatalf("error text not escaped: %q", msg)
	}
}

func TestValidateContext_NoContext(t *testing.T) {
	for _, ctx := range []interface{}{nil, []interface{}{}} {
		if err := ValidateContext(ctx, nil); !errors.Is(err, ErrUnknownContext) {
			t.Fatalf("%v: err = %v, want ErrUnknownContext", ctx, err)
		}
	}
}
