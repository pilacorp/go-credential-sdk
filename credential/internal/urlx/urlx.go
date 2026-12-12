// Package urlx parses URLs that come from a credential as the WHATWG URL
// Standard does, at a cost linear in their length.
package urlx

import (
	"errors"
	"fmt"
	"strings"

	whatwgerrors "github.com/nlnwa/whatwg-url/errors"
	whatwgurl "github.com/nlnwa/whatwg-url/url"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// MaxBytes bounds a URL. The URL Standard sets no limit, and the parser takes
// time quadratic in the length of a userinfo or host.
const MaxBytes = 8 << 10

// maxAuthorityBytes bounds the authority (userinfo, host and port). A DNS name
// is at most 253 bytes. The parser spends far more per authority byte than
// per path byte (an 8 KiB authority of '@' costs 140 ms), so this bound, not
// MaxBytes, keeps a document of many URLs cheap. It refuses a few valid URLs:
// a host percent-encoded or IDN-encoded past 255 bytes, a port padded with
// zeros.
const maxAuthorityBytes = 255

// lenientParser repairs what the standard lets a parser repair.
var lenientParser = whatwgurl.NewParser()

// Parse parses raw as a URL of the WHATWG URL Standard, with no base, so a
// URL with no scheme fails. It refuses, before parsing, a URL longer than
// MaxBytes and one whose authority is longer than maxAuthorityBytes. field
// names the property in error text; raw and the parser's message, which
// holds the whole input, are clipped there.
//
// What the parser repairs it accepts: its callers fetch or compare the URL it
// returns.
func Parse(raw, field string) (*whatwgurl.Url, error) {
	if len(raw) > MaxBytes {
		return nil, fmt.Errorf("%s is %d bytes; this SDK accepts at most %d for a URL", field, len(raw), MaxBytes)
	}
	if err := checkAuthority(raw); err != nil {
		return nil, fmt.Errorf("%s %q %w", field, errtext.Clip(raw), err)
	}
	u, err := lenientParser.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s %q must be a URL of the WHATWG URL Standard: %s", field, errtext.Clip(raw), errtext.Clip(err.Error()))
	}
	return u, nil
}

// CheckAnyLength reports whether raw is a valid URL string, of any length. It
// is for a member a standard requires to be a URL and bounds nowhere, such as
// an id of the VC Data Model: the size of the document is its caller's to
// bound. The authority bound stays, and with it the cost stays linear in the
// length.
//
// Unlike Parse it refuses what the parser only repairs, such as a space in a
// path or a backslash after "https:": the standard calls that a validation error, the
// string is then no valid URL string (URL Standard §1.1, §4.3), and the document
// holds the string, not the repaired URL. Credentials in the URL are among them.
func CheckAnyLength(raw, field string) error {
	if err := checkAuthority(raw); err != nil {
		return fmt.Errorf("%s %q %w", field, errtext.Clip(raw), err)
	}
	// "!" is a URL code point (URL Standard §4.3) that whatwg-url v0.6.2 does
	// not know. "$" is another, and the parser gives neither a meaning in any
	// state, so a string is valid with the one when it is with the other.
	_, err := strictParser.Parse(strings.ReplaceAll(raw, "!", "$"))
	if err == nil {
		return nil
	}
	// The parser's own text quotes the string it was given, not raw.
	reason := errtext.Clip(err.Error())
	var invalid *whatwgerrors.ValidationError
	if errors.As(err, &invalid) {
		reason = string(invalid.Type())
	}
	return fmt.Errorf("%s %q must be a URL of the WHATWG URL Standard: %s", field, errtext.Clip(raw), reason)
}

// strictParser refuses a string with any validation error.
var strictParser = whatwgurl.NewParser(whatwgurl.WithFailOnValidationError())

// checkAuthority finds the authority the way the WHATWG parser does: leading
// and trailing C0 controls and spaces trimmed, tab and newline removed; for a
// special scheme other than file every '/' and '\' after "scheme:" skipped,
// and the authority ends at '/', '\', '?' or '#'; for file only after exactly
// two of '/' or '\'; for another scheme only after "//", ending at '/', '?' or
// '#'. A URL with an opaque path has no authority.
func checkAuthority(raw string) error {
	s := strings.TrimFunc(raw, func(r rune) bool { return r <= ' ' })
	s = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
	colon := strings.IndexByte(s, ':')
	if colon < 0 {
		return nil // no scheme: the parse fails at once
	}
	rest := s[colon+1:]
	enders := "/?#"
	switch strings.ToLower(s[:colon]) {
	case "ftp", "http", "https", "ws", "wss":
		rest = strings.TrimLeft(rest, `/\`)
		enders = `/\?#`
	case "file":
		if len(rest) < 2 || !isSlash(rest[0]) || !isSlash(rest[1]) {
			return nil
		}
		rest = rest[2:]
		enders = `/\?#`
	default:
		var ok bool
		if rest, ok = strings.CutPrefix(rest, "//"); !ok {
			return nil
		}
	}
	authority := rest
	if end := strings.IndexAny(rest, enders); end >= 0 {
		authority = rest[:end]
	}
	if len(authority) > maxAuthorityBytes {
		return fmt.Errorf("has a %d-byte authority (userinfo, host and port); this SDK accepts at most %d", len(authority), maxAuthorityBytes)
	}
	return nil
}

func isSlash(c byte) bool { return c == '/' || c == '\\' }
