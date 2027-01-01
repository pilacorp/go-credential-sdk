package credschema

import (
	"strings"
	"testing"
	"time"
)

func TestCheckIDNEmail(t *testing.T) {
	for value, want := range map[any]bool{
		"실례@실례.테스트": true, "joe@example.com": true, `"a@b"@example.com`: true, 12: true, nil: true,
		"2962": false, "": false, "@": false, "@example.com": false, "joe@": false,
	} {
		if err := checkIDNEmail(value); (err == nil) != want {
			t.Errorf("%q: err = %v, want valid: %v", value, err, want)
		}
	}
}

// Validation 2020-12 §7.3.3: a host name as in RFC 1123 §2.1, or one with U-labels
// and A-labels (RFC 5890 §2.3.2). The rows cite the rule of IDNA2008 that decides;
// the godoc of vc.WithCheckSchemaFormat says which of its rules are not applied.
func TestCheckIDNHostname(t *testing.T) {
	label63, name253 := strings.Repeat("a", 63), strings.Repeat("a.", 126)+"a"
	for _, tc := range []struct {
		rule  string
		value any
		want  bool
	}{
		{"§7.3.3: what hostname takes", "example.com", true},
		{"", "EXAMPLE.com", true},
		{"", "example.com.", true},
		{"", "1host.h-2", true},
		{"", "ab--cd", true},
		{"", label63, true},
		{"", label63 + "a", false},
		{"", name253, true},
		{"", name253 + ".", true},
		{"", name253 + "a", false},
		{"", "a_b", false},
		{"", "-a", false},
		{"", "a-", false},
		{"", "a..b", false},
		{"", "a.b..", false},
		{"", "", false},
		{"", ".", false},
		{"no string", 12, true},
		{"", nil, true},

		{"RFC 5890 §2.3.2.1: U-label", "실례.테스트", true},
		{"", "bücher.example", true},
		{"its A-label", "xn--bcher-kva.example", true},
		{"§2.3.2.4: in any case", "XN--Bcher-KVA.example", true},
		{"an A-label has to decode", "xn--X", false},
		{"", "xn--99999999", false},
		{"at most 63 characters as an A-label", strings.Repeat("ü", 60), false},
		{"RFC 5891 §4.2.3.1: hyphens", "ü-", false},
		{"", "-ü", false},
		{"", "xn----eha", false}, // -ü
		{"counted in characters, not bytes", "ü--a", true},
		{"", "xn----a-goa", true},
		{"a label of hostname, beside a U-label", "ab--cd.실례", true},
		{"RFC 3490 §3.1: separators", "a\u3002b\uff0ec\uff61d", true},
		{"", "\u3002", false},

		{"RFC 5892 §2.1: neither letter nor digit", "\u2603", false},
		{"", "xn--n3h", false},
		{"", "a\u2160", false},
		{"", "a\u20dd", false},
		{"", "a\u2010b", false},
		{"", "a\u00b2", false},
		{"", "a\u0085", false},
		{"", "XN--N3H", false},
		{"", "a\u00a0", false},
		{"", "a\u0001", false},
		{"", "a\ue000", false},
		{"", "\u01c5", false},
		{"Cherokee has capitals", "\u13a0", true},
		{"maybe a letter of a later Unicode", "\U00033480", true},
		{"§2.3: ignorable", "a\u00ad", false},
		{"§2.6: PVALID", "\u00df\u03c2\u0f0b\u3007", true},
		{"", "\u06fd\u06fe", true},
		{"appendix A: in their context", "\u0915\u094d\u200d\u0937", true},
		{"", "\u0628\u064a\u200c\u0628\u064a", true},
		{"a mark between", "\u0628\u064e\u200c\u064e\u0627", true},
		{"the letter of Joining_Type T between", "\U0001e922\U0001e94b\u200c\U0001e94b\U0001e922", true},
		{"a virama before", "\u0915\u094d\u200c\u0937", true},
		{"A.3", "l\u00b7l", true},
		{"A.4", "\u03b1\u0375\u03b2", true},
		{"A.5", "\u05d0\u05f3\u05d1", true},
		{"A.6", "\u05d0\u05f4\u05d1", true},
		{"A.7", "\u30fb\u3041", true},
		{"", "\u30fb\u30a1", true},
		{"", "\u30fb\u4e08", true},
		{"A.8, A.9", "\u0628\u0660\u0628", true},
		{"", "\u06f00", true},
	} {
		if err := checkIDNHostname(tc.value); (err == nil) != tc.want {
			t.Errorf("%s: %+q: err = %v, want valid: %v", tc.rule, tc.value, err, tc.want)
		}
	}

	// Refused by its length alone.
	var long strings.Builder
	for i := range 100_000 {
		long.WriteRune(rune(0x4e00 + i%20_000))
	}
	start := time.Now()
	if err := checkIDNHostname(long.String()); err == nil || time.Since(start) > time.Second {
		t.Errorf("a name that is too long: err = %v after %v, want one at once", err, time.Since(start))
	}
}
