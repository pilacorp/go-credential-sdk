// Package errtext bounds the input values copied into error messages. A value
// from a fetched or presented document can be megabytes long, and callers log
// the errors the SDK returns.
package errtext

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxValue is the most bytes of one value an error message carries.
const MaxValue = 256

// Clip returns s cut to at most its first 256 bytes, with "..." when it was
// cut. The cut falls on a UTF-8 character boundary, so a valid string stays
// valid in logs.
func Clip(s string) string {
	if len(s) <= MaxValue {
		return s
	}
	n := MaxValue
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

// Value returns v, a value decoded from JSON, written back as JSON and cut as
// Clip cuts, so an error shows 5 or {"id":5} as the token carried it, not Go
// syntax. Characters %q escapes, which encoding/json writes raw (DEL, the C1
// controls, the bidi marks), are written as \uXXXX: a log viewer would act on
// them. A value JSON cannot encode is shown by its Go type.
func Value(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("a %T", v)
	}
	var out strings.Builder
	for _, r := range string(b) {
		if out.Len() > MaxValue {
			break // Clip cuts here; the rest of a long value is not walked.
		}
		if strconv.IsPrint(r) {
			out.WriteRune(r)
			continue
		}
		for _, unit := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&out, `\u%04x`, unit)
		}
	}
	return Clip(out.String())
}
