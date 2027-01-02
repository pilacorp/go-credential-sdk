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
// a "/" (RFC 3986 §5.2, DID Core §3.2.2). An id with no host, a dot segment or more than the DID reads none.
func At(document string) Base {
	url, _, _ := strings.Cut(document, "?")
	scheme, rest, _ := strings.Cut(url, ":")
	after, isURL := strings.CutPrefix(rest, "//")
	host, path, _ := strings.Cut(after+"/", "/")
	if (scheme == "did") == isURL || !isURL && (path != "" || url != document) || host == "" || !hasScheme(url) ||
		strings.Contains(url, "#") || strings.Contains("/"+path, "/./") || strings.Contains("/"+path, "/../") {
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

// Short returns the shortest text the document may write ref as: "#x", a path segment, or ref. Two refs have one
// Short exactly when Resolve gives one URL. It cuts ref and builds nothing: a document may list thousands of ids of
// a few bytes beside an id of its own of any length.
func (b Base) Short(ref string) string {
	if segment, ok := strings.CutPrefix(ref, b.directory); ok && b.directory != "" && IsSegment(segment) {
		return segment
	}
	return Fragment(b.document, ref)
}

// Fragment is Short without the path segments: ref as "#x" when it is of document, written so or in full.
func Fragment(document, ref string) string {
	if !strings.HasPrefix(ref, "#") {
		if fragment, ok := CutDocument(document, ref); ok {
			return fragment
		}
	}
	return ref
}

// CutDocument returns the "#x" of url, which is absolute, and whether url is of document.
func CutDocument(document, url string) (fragment string, ok bool) {
	if n := len(document); len(url) > n && url[n] == '#' && url[:n] == document {
		return url[n:], true
	}
	return "", false
}

// Name is one verification method, to find among the ids of a document.
type Name struct{ URL, short string } // URL is absolute

// Name returns the Name of ref.
func (b Base) Name(ref string) Name { return Name{b.Resolve(ref), b.Short(ref)} }

// Forms returns every text Is accepts.
func (n Name) Forms() []string {
	if n.short == n.URL || strings.HasPrefix(n.URL, "#") {
		return []string{n.short}
	}
	return []string{n.URL, n.short}
}

// Is reports whether ref, as the document writes it, names n. It takes no id apart: a document is searched
// once for each key it lists. A ref that starts with "#" is relative even when the URL starts so too.
func (n Name) Is(ref string) bool {
	return ref == n.short || len(n.short) < len(n.URL) && ref == n.URL && !strings.HasPrefix(ref, "#")
}

// IsSegment reports whether ref is one path segment of unreserved characters (RFC 3986 §2.3), not "." or "..".
func IsSegment(ref string) bool {
	for i := 0; i < len(ref); i++ {
		c, letter := ref[i], ref[i]|0x20
		if (letter < 'a' || letter > 'z') && (c < '0' || c > '9') && strings.IndexByte("-._~", c) < 0 {
			return false
		}
	}
	return ref != "" && ref != "." && ref != ".."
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
