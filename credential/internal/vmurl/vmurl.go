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
