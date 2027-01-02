// Package vmurl takes a verification method URL apart.
package vmurl

import (
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/urlx"
)

// Document returns the URL of the document that defines the verification method
// url: url up to its first "#" (CID 1.0 §3.3). It is "" for a url with no
// fragment, which does not say where its document is. url must be absolute, of
// any scheme, and a valid URL: "If vmIdentifier is not a valid URL, an error MUST
// be raised" (CID 1.0 §3.3 step 1). Only the syntax is checked: url is returned
// and compared as written.
//
// A DID URL with a fragment is not held to that. Each release signed and verified
// with any such id, so a document may have one that is no valid URL.
func Document(url string) (string, error) {
	if !hasScheme(url) {
		return "", fmt.Errorf("verification method %q is not an absolute URL", errtext.Clip(url))
	}
	document, _, found := strings.Cut(url, "#")
	if !found || !strings.HasPrefix(url, "did:") {
		if err := urlx.CheckAnyLength(url, "verification method"); err != nil {
			return "", err
		}
	}
	if !found {
		return "", nil
	}
	return document, nil
}

// Base reads the relative ids and kids of one document: "#x", and one path segment
// such as "key-1". Any other form is left as written.
type Base struct{ document, directory string }

// At returns the Base of the document with this id. A segment follows the last "/" of its path, or the DID and
// a "/" (RFC 3986 §5.2, DID Core §3.2.2). A missing host, a dot segment, a backslash
// before the query or extra components on a DID leave a segment unresolved.
func At(document string) Base {
	url, _, _ := strings.Cut(document, "?")
	scheme, rest, _ := strings.Cut(url, ":")
	after, isURL := strings.CutPrefix(rest, "//")
	host, path, _ := strings.Cut(after+"/", "/")
	if (scheme == "did") == isURL || !isURL && (path != "" || url != document) || host == "" || !hasScheme(url) ||
		strings.ContainsAny(url, "#\\") || strings.Contains("/"+path, "/./") || strings.Contains("/"+path, "/../") {
		return Base{document, ""}
	}
	if path == "" {
		return Base{document, url + "/"}
	}
	return Base{document, url[:strings.LastIndexByte(url, '/')+1]}
}

// before returns what precedes ref in its absolute form.
func (b Base) before(ref string) string {
	switch {
	case strings.HasPrefix(ref, "#"):
		return b.document
	case IsSegment(ref):
		return b.directory // empty when the document reads no segment
	}
	return ""
}

// Resolve returns ref made absolute.
func (b Base) Resolve(ref string) string { return b.before(ref) + ref }

// Is reports whether Resolve(ref) is url, without building it: a document may list thousands of ids.
func (b Base) Is(ref, url string) bool {
	before, ok := strings.CutSuffix(url, ref)
	return ok && (before == "" || before == b.document || before == b.directory) && before == b.before(ref) // cheap first
}

// IsSegment reports whether ref is one path segment of unreserved characters (RFC 3986 §2.3), not "." or "..".
func IsSegment(ref string) bool {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
	return strings.Trim(ref, unreserved) == "" && ref != "" && ref != "." && ref != ".."
}

// hasScheme reports whether url starts with a scheme (RFC 3986 §3.1) and has
// something after it.
func hasScheme(url string) bool {
	scheme, rest, found := strings.Cut(url, ":")
	if !found || scheme == "" || rest == "" {
		return false
	}
	for i := 0; i < len(scheme); i++ {
		c := scheme[i] | 0x20
		letter := c >= 'a' && c <= 'z'
		if !letter && (i == 0 || !strings.ContainsRune("0123456789+-.", rune(scheme[i]))) {
			return false
		}
	}
	return true
}
