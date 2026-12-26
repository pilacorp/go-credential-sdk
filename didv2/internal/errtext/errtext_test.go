package errtext

import (
	"strings"
	"testing"
)

func TestQuote(t *testing.T) {
	x256 := strings.Repeat("x", 256)
	for name, tc := range map[string]struct{ in, want string }{
		"short":                {"did:nda:0xabc#key-1", `"did:nda:0xabc#key-1"`},
		"empty":                {"", `""`},
		"line break":           {"a\r\nb", `"a\r\nb"`},
		"256 bytes":            {x256, `"` + x256 + `"`},
		"257 bytes":            {x256 + "y", `"` + x256 + `"...`},
		"a rune at the cut":    {x256[:255] + "éz", `"` + x256[:255] + `"...`},
		"a rune up to the cut": {x256[:254] + "éz", `"` + x256[:254] + `é"...`},
		"not UTF-8":            {strings.Repeat("\x80", 300), `"` + strings.Repeat(`\x80`, 252) + `"...`},
	} {
		t.Run(name, func(t *testing.T) {
			if got := Quote(tc.in); got != tc.want {
				t.Errorf("Quote = %s, want %s", got, tc.want)
			}
		})
	}
}
