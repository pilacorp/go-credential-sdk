// Package urlref makes the ids a document writes absolute, so that two of them can be compared
// (DID Core 1.0 §3.2.2, CID 1.0 §3.3, RFC 3986 §5.2).
//
// This file is in the root module and in digitalcredential, until a module under internal that both can import holds
// it. A fix goes into both in one change.
package urlref

import (
	"slices"
	"strings"
)

// Base resolves the references of one document. Its methods are not safe for concurrent use.
type Base struct {
	document                string // its id as written, without a fragment (RFC 3986 §5.1)
	url                     string // document without dot segments (RFC 3986 §5.2.1); "" until a reference needs it
	scheme, authority, path int    // where each ends in url
	dirs                    []int  // where each directory of the path ends, its "/" included; nil until asked for
}

// ID is a reference made absolute. Two references of one document are the same URL exactly when their IDs are equal.
// It holds no copy of the document's id, which can be far longer than the references.
type ID struct {
	document bool   // the URL is that of the document, and rest its fragment
	shared   int    // else, how much of the document's URL it starts with, as much as can be
	rest     string // and what comes after
}

// At returns the Base of the document with this id.
func At(document string) *Base {
	document, _, _ = strings.Cut(document, "#")
	return &Base{document: document}
}

// take takes the id of the document apart, once.
func (b *Base) take() {
	if b.url != "" {
		return
	}
	b.url = b.document
	if _, authority, path := split(b.url); hasDots(b.url[authority:path]) {
		b.url = b.url[:authority] + withoutDots(b.url[authority:path]) + b.url[path:]
	}
	b.scheme, b.authority, b.path = split(b.url)
}

// Document returns the id of the document, as written and without a fragment.
func (b *Base) Document() string { return b.document }

// directories returns where each directory of the path ends. A document can write thousands of "../" references, and
// its id, of any length, is read once for all of them.
func (b *Base) directories() []int {
	if b.dirs == nil {
		path := b.url[b.authority:b.path]
		b.dirs = make([]int, 0, strings.Count(path, "/"))
		for i := range len(path) {
			if path[i] == '/' {
				b.dirs = append(b.dirs, b.authority+i+1)
			}
		}
	}
	return b.dirs
}

// ID resolves ref by RFC 3986 §5.2.2. Percent-encoding and the case of letters are left as written (§6.2.2).
func (b *Base) ID(ref string) ID {
	if after := strings.TrimPrefix(ref, b.document); after == "" || after[0] == '#' { // most ids
		return ID{document: true, rest: after}
	}
	b.take()
	scheme, authority, pathEnd := split(ref)
	path, after := ref[authority:pathEnd], ref[pathEnd:]
	shared, rest := 0, ref
	switch {
	case scheme > 0:
		if hasDots(path) {
			rest = ref[:authority] + withoutDots(path) + after
		}
	case authority > 0: // "//authority"
		shared = b.scheme
		if hasDots(path) {
			rest = ref[:authority] + withoutDots(path) + after
		}
		if b.url[:b.scheme] == "did:" { // a DID writes its authority without "//" (DID Core 1.0 §3.2.2)
			rest = rest[len("//"):]
		}
	case strings.HasPrefix(path, "/"):
		shared = b.authority
		if hasDots(path) {
			rest = withoutDots(path) + after
		}
	case path != "":
		shared, rest = b.merge(path, after, ref)
	case strings.HasPrefix(ref, "?"):
		shared = b.path
	}
	tail := b.url[shared:]
	if after, ok := strings.CutPrefix(rest, tail); ok {
		if after == "" || after[0] == '#' {
			return ID{document: true, rest: after}
		}
		return ID{shared: len(b.url), rest: after}
	}
	const block = 64 // compared at once: a document can write thousands of ids that start as its own does
	n := 0
	for n+block <= min(len(rest), len(tail)) && rest[n:n+block] == tail[n:n+block] {
		n += block
	}
	for n < len(rest) && rest[n] == tail[n] {
		n++
	}
	return ID{shared: shared + n, rest: rest[n:]}
}

// merge resolves ref, a relative path and what comes after it (RFC 3986 §5.2.3, §5.2.4).
func (b *Base) merge(path, after, ref string) (shared int, rest string) {
	up, rooted, rest := 0, false, ref
	if hasDots(path) {
		up, rooted, path = climb(path)
		rest = path + after
	}
	dirs := b.directories()
	rootless := b.path > b.authority && b.url[b.authority] != '/'
	switch {
	case len(dirs) > 0 && (up < len(dirs) || !rootless):
		return dirs[max(0, len(dirs)-1-up)], rest
	case len(dirs) > 0 || rooted || b.authority > b.scheme:
		return b.authority, "/" + rest
	}
	return b.authority, rest // "urn:a" has no directory and no authority
}

// Resolve returns ref made absolute. A URL of the document itself starts as the document writes its id.
func (b *Base) Resolve(ref string) string { return b.URL(ref, b.ID(ref)) }

// URL is Resolve(ref) for a caller that has id, which must be b.ID(ref): of another ref it gives that one's URL.
func (b *Base) URL(ref string, id ID) string {
	if b.InFull(ref, id) {
		return ref // nothing to join
	}
	return b.head(id) + id.rest
}

// InFull reports whether ref is written as the URL it stands for. id must be b.ID(ref).
func (b *Base) InFull(ref string, id ID) bool {
	rest, ok := strings.CutPrefix(ref, b.head(id))
	return ok && rest == id.rest
}

// head returns what of id comes from the document.
func (b *Base) head(id ID) string {
	if id.document {
		return b.document
	}
	b.take()
	return b.url[:id.shared]
}

// Fragment returns the "#fragment" of id, as every reference that is id ends, and whether id is that of a part of the
// document. It is empty when there is none.
func (id ID) Fragment() (string, bool) {
	_, after, found := strings.Cut(id.rest, "#")
	if !found {
		return "", false
	}
	return id.rest[len(id.rest)-len(after)-len("#"):], id.document && after != ""
}

// Absolute reports whether ref starts with a scheme (RFC 3986 §3.1, §4.3) and has something after it.
func Absolute(ref string) bool {
	scheme, _, _ := split(ref)
	return scheme > 0 && len(ref) > scheme
}

// split returns where the scheme with its ":", the authority and the path of ref end.
func split(ref string) (scheme, authority, path int) {
	path = len(ref)
	for _, c := range []byte("#?") {
		if i := strings.IndexByte(ref[:path], c); i >= 0 {
			path = i
		}
	}
	if i := strings.IndexByte(ref[:path], ':'); i > 0 && isScheme(ref[:i]) {
		scheme = i + 1
	}
	start := scheme
	if strings.HasPrefix(ref[scheme:path], "//") {
		start += len("//")
	} else if ref[:scheme] != "did:" { // whose method and id are its authority (DID Core 1.0 §3.2.2)
		return scheme, scheme, path
	}
	if i := strings.IndexByte(ref[start:path], '/'); i >= 0 {
		return scheme, start + i, path
	}
	return scheme, path, path
}

func isScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		letter := s[i] | 0x20
		if (letter < 'a' || letter > 'z') && (i == 0 || strings.IndexByte("0123456789+-.", s[i]) < 0) {
			return false
		}
	}
	return s != ""
}

// hasDots reports whether a segment of path is "." or "..". One that only starts with a dot stays (RFC 3986 §5.2.4),
// also in a URL made absolute, which would else be taken apart again each time it is read.
func hasDots(path string) bool {
	if strings.IndexByte(path, '.') < 0 {
		return false
	}
	for _, dots := range []string{".", ".."} {
		if path == dots || strings.HasPrefix(path, dots+"/") || strings.HasSuffix(path, "/"+dots) || strings.Contains(path, "/"+dots+"/") {
			return true
		}
	}
	return false
}

// withoutDots removes the dot segments of a path that is not merged with another (RFC 3986 §5.2.4).
func withoutDots(path string) string {
	if !hasDots(path) {
		return path
	}
	relative, absolute := strings.CutPrefix(path, "/")
	_, rooted, rest := climb(relative)
	if absolute || rooted {
		return "/" + rest
	}
	return rest
}

// climb removes the dot segments of a relative path. up is the number of directories it leaves upwards. rooted
// says that a ".." took away its first segment: on its own, what is left then starts with "/" (RFC 3986 §5.2.4 2C).
func climb(path string) (up int, rooted bool, rest string) {
	kept := slices.Grow(make([]string, 0, 8), strings.Count(path, "/")+1) // on the stack when it is short
	last := ""
	for s := range strings.SplitSeq(path, "/") {
		last = s
		switch {
		case s == "..":
			if len(kept) == 0 {
				up++
				continue
			}
			kept = kept[:len(kept)-1]
			rooted = rooted || len(kept) == 0
		case s != ".":
			kept = append(kept, s)
		}
	}
	if last == "." || last == ".." {
		kept = append(kept, "") // the directory itself
	}
	return up, rooted, strings.Join(kept, "/")
}
