// Package errtext bounds the input values module didv2 copies into error
// messages. credential/internal/errtext of the root module keeps the same limit;
// this module cannot import it.
package errtext

import (
	"strconv"
	"unicode/utf8"
)

// maxValue is the most bytes of one value an error message carries.
const maxValue = 256

// Quote returns s as a Go string literal, so a line break or another control
// character in it cannot act on a log. A value over 256 bytes is cut to at most
// its first 256, on a UTF-8 character boundary, and marked with "..." after the
// closing quote.
func Quote(s string) string {
	if len(s) <= maxValue {
		return strconv.Quote(s)
	}
	n := maxValue
	for n > maxValue-utf8.UTFMax && !utf8.RuneStart(s[n]) {
		n--
	}

	return strconv.Quote(s[:n]) + "..."
}
