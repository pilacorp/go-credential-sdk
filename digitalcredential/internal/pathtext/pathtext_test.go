package pathtext

import (
	"slices"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/jose/sdjwt"
)

func TestFormat(t *testing.T) {
	n32 := strings.Repeat("n", 32)
	for name, tc := range map[string]struct {
		path []any
		want string
	}{
		"empty":                  {nil, `[]`},
		"name, index, null":      {[]any{"nationalities", 0, nil}, `["nationalities",0,null]`},
		"no path element":        {[]any{"a", 1.5}, `["a",float64]`},
		"letters stay readable":  {[]any{"địa_chỉ"}, `["địa_chỉ"]`},
		"what does not print":    {[]any{"a\n\"\x1b\u202e"}, `["a\n\"\x1b\u202e"]`},
		"32 bytes":               {[]any{n32}, `["` + n32 + `"]`},
		"33 bytes":               {[]any{n32 + "n"}, `["` + n32 + `"...]`},
		"cut before a character": {[]any{n32[:31] + "é"}, `["` + n32[:31] + `"...]`},
		"no UTF-8":               {[]any{strings.Repeat("\x80", 33)}, `["` + strings.Repeat(`\x80`, 29) + `"...]`},
		"64 elements":            {slices.Repeat([]any{7}, 64), `[` + strings.Repeat("7,", 63) + `7]`},
		"65 elements":            {slices.Repeat([]any{7}, 65), `[` + strings.Repeat("7,", 63) + `7]...`},
	} {
		if got := Format(tc.path); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
		// A caller reads the same path in an error of either module.
		if text := (&sdjwt.PathError{Path: tc.path}).Error(); !slices.Contains(tc.path, nil) && !strings.Contains(text, tc.want) {
			t.Errorf("%s: sdjwt.PathError writes %s, want %s in it", name, text, tc.want)
		}
	}
}
