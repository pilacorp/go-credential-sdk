package ctxhint_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ctxhint"
)

func TestApprovable(t *testing.T) {
	v2 := "https://www.w3.org/ns/credentials/v2"
	unknown := processor.ValidateContext([]interface{}{v2, map[string]interface{}{"a": "https://example.org/a"}}, nil)
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"unknown entry", unknown, true},
		{"unknown entry, wrapped", fmt.Errorf("gate: %w", unknown), true},
		{"URL no loader answers", processor.ValidateContext([]interface{}{v2, "https://contexts.invalid/a"}, nil), false},
		{"empty @context", processor.ValidateContext(nil, nil), false},
		{"number entry", processor.ValidateContext([]interface{}{v2, 42.0}, nil), false},
		{"other error", errors.New("boom"), false},
		{"nil", nil, false},
	} {
		if got := ctxhint.Approvable(tc.err); got != tc.want {
			t.Errorf("%s: Approvable(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}
