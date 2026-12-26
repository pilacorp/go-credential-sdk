package errtext

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClip(t *testing.T) {
	if got := Clip("did:example:issuer"); got != "did:example:issuer" {
		t.Errorf("Clip(short) = %q, want it unchanged", got)
	}
	if whole := strings.Repeat("x", 256); Clip(whole) != whole {
		t.Errorf("Clip(256 bytes) = %q, want it unchanged: nothing is cut", Clip(whole))
	}
	got := Clip(strings.Repeat("x", 300))
	if len(got) != 259 || !strings.HasSuffix(got, "...") {
		t.Errorf("Clip(300 bytes) has %d bytes, want 256 and \"...\"", len(got))
	}
}

func TestClip_KeepsUTF8Whole(t *testing.T) {
	got := Clip("a" + strings.Repeat("é", 200)) // 'é' is 2 bytes; byte 256 falls inside one
	if !utf8.ValidString(got) {
		t.Errorf("Clip cut a UTF-8 character: %q", got)
	}
}

// Value writes a value decoded from JSON back as the JSON a token carried, so
// the reader sees 5 or {"id":5}, not Go's float64(5) or map syntax.
func TestValue(t *testing.T) {
	for _, c := range []struct {
		v    interface{}
		want string
	}{
		{5.0, "5"},
		{true, "true"},
		{nil, "null"},
		{"x", `"x"`},
		{map[string]interface{}{"id": 5.0}, `{"id":5}`},
		{[]interface{}{"a", 1.5}, `["a",1.5]`},
	} {
		if got := Value(c.v); got != c.want {
			t.Errorf("Value(%#v) = %s, want %s", c.v, got, c.want)
		}
	}
	if got := Value(strings.Repeat("x", 1000)); len(got) != MaxValue+len("...") {
		t.Errorf("Value(1000-byte string) has %d bytes, want %d", len(got), MaxValue+3)
	}
}

func TestLine(t *testing.T) {
	for in, want := range map[string]string{
		`502 "Bad" \ Gateway é`: `502 "Bad" \ Gateway é`,
		"a\r\nb\x1b[31m\u202e":  `a\u000d\u000ab\u001b[31m\u202e`,
	} {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Line(strings.Repeat("\n", 1<<20)); len(got) > MaxValue+len("...") {
		t.Errorf("a long text is %d bytes", len(got))
	}
}

// encoding/json writes DEL, the C1 controls and the format characters raw; a
// terminal or log viewer acts on them. Value escapes what %q escapes.
func TestValue_EscapesWhatIsNotPrintable(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"a\x7fb", `"a\u007fb"`},
		{"\u009b31m", `"\u009b31m"`},
		{"\u202egpj", `"\u202egpj"`},
		{"\U000e0041", `"\udb40\udc41"`},
		{"Tiếng Việt", `"Tiếng Việt"`},
	} {
		if got := Value(c.in); got != c.want {
			t.Errorf("Value(%q) = %+q, want %+q", c.in, got, c.want)
		}
	}
	got := Value(strings.Repeat("\u009b", 1000))
	if len(got) != MaxValue+len("...") {
		t.Errorf("Value(1000 control characters) has %d bytes, want %d", len(got), MaxValue+3)
	}
}
