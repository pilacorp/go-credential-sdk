// Package pathtext writes a claim path into an error text. The path comes from
// the caller, a credential or a publisher's document and can be as long as they
// like, while the text is logged and passed on, so only a bounded start of it is
// written.
package pathtext

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/pilacorp/go-credential-sdk/jose"
)

// maxName is the most bytes of one name that are written, before quoting.
const maxName = 32

// Format writes p as a JSON-like array, e.g. ["nationalities",0,null]: its first
// jose.MaxJSONDepth elements, each name quoted and cut to its first 32 bytes,
// with "..." after what was cut. An element that no path holds is written as its
// Go type. This is the text of sdjwt.PathError, except that nil is written null;
// the jose module has its own copy, which this module cannot import.
func Format(p []any) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, el := range p[:min(len(p), jose.MaxJSONDepth)] {
		if i > 0 {
			b.WriteByte(',')
		}
		switch v := el.(type) {
		case string:
			b.WriteString(quote(v))
		case int:
			b.WriteString(strconv.Itoa(v))
		case nil:
			b.WriteString("null")
		default:
			fmt.Fprintf(&b, "%T", el)
		}
	}
	b.WriteByte(']')
	if len(p) > jose.MaxJSONDepth {
		b.WriteString("...")
	}
	return b.String()
}

// quote cuts at a rune boundary, looking back at most 3 bytes from maxName, so
// bytes that are no UTF-8 lose at most 3 more.
func quote(s string) string {
	if len(s) <= maxName {
		return strconv.Quote(s)
	}
	cut := maxName
	for i := 1; i < utf8.UTFMax && !utf8.RuneStart(s[cut]); i++ {
		cut--
	}
	return strconv.Quote(s[:cut]) + "..."
}
