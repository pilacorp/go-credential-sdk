package credschema

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/net/idna"
)

// idnFormats are the formats of JSON Schema Validation 2020-12 §7.3 that the
// evaluator does not know.
var idnFormats = map[string]*jsonschema.Format{
	"idn-email":    {Name: "idn-email", Validate: checkIDNEmail},
	"idn-hostname": {Name: "idn-hostname", Validate: checkIDNHostname},
}

// checkIDNEmail wants something on both sides of an @. For an email address "a
// minimal validation is sufficient" (JSON Schema Validation 2020-12 §7.2.2).
func checkIDNEmail(v any) error {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	if at := strings.LastIndexByte(s, '@'); at < 1 || at == len(s)-1 {
		return errors.New("no mailbox")
	}
	return nil
}

// maxHostname is the longest host name in ASCII, without a dot at the end: 255
// octets on the wire (RFC 1035 §2.3.4).
const maxHostname = 253

var (
	errHostname = errors.New("no internationalized host name")
	// ldhLabel is a label of a host name in ASCII (RFC 1123 §2.1).
	ldhLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	// fullStops writes the label separators of RFC 3490 §3.1 as the ASCII one.
	// IDNA2008 leaves them to the application; the official test suite of JSON
	// Schema has them in valid names.
	fullStops = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".")
	// noLetterDigits are the categories that RFC 5892 §2.1 leaves out, but for code
	// points Go does not know yet.
	noLetterDigits = []*unicode.RangeTable{unicode.Lt, unicode.Me, unicode.Nl, unicode.No, unicode.P, unicode.S, unicode.Z,
		unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs}
)

// exceptions are the code points of noLetterDigits that a label can hold: PVALID or
// CONTEXTO by RFC 5892 §2.6, and the two joiners (§2.8).
const exceptions = "\u00b7\u0375\u05f3\u05f4\u06fd\u06fe\u0f0b\u3007\u30fb\u200c\u200d"

// checkIDNHostname takes a host name as the format hostname does, with a dot at
// the end or without, whose labels may be U-labels and A-labels (JSON Schema
// Validation 2020-12 §7.3.3, RFC 5890 §2.3.2.3). It refuses a label behind "xn--"
// that does not decode, or decodes to what no label can hold: it is no A-label
// (§2.3.2.1). hostname takes it, and the Note in §7.3.3, by which what is valid
// under hostname is valid here too, reads the other way. Left out are other
// rules of IDNA2008, most of which need tables of their own: which letters are
// DISALLOWED, normal form, a mark in front, "--" in third place, Bidi and context.
func checkIDNHostname(v any) error {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	// Each code point takes a byte or more in ASCII: this name is too long, and its
	// labels need not be looked at.
	if utf8.RuneCountInString(s) > maxHostname+1 {
		return errHostname
	}
	length := -1 // of the name in ASCII, without the dot at the end
	for label := range strings.SplitSeq(strings.TrimSuffix(fullStops.Replace(s), "."), ".") {
		ascii, err := idna.Punycode.ToASCII(label)
		if err != nil || !ldhLabel.MatchString(ascii) {
			return errHostname
		}
		u, err := idna.Punycode.ToUnicode(strings.ToLower(ascii)) // case does not count in an A-label (RFC 5890 §2.3.2.4)
		if err != nil || strings.HasPrefix(u, "-") || strings.HasSuffix(u, "-") || strings.ContainsFunc(u, isNoLetterDigit) {
			return errHostname
		}
		length += 1 + len(ascii)
	}
	if length > maxHostname {
		return errHostname
	}
	return nil
}

func isNoLetterDigit(r rune) bool {
	return r != '-' && unicode.In(r, noLetterDigits...) && !strings.ContainsRune(exceptions, r)
}
