// Package relatedresource holds what a verifier uses to the digests a
// credential states for it in relatedResource (VC Data Model 2.0 §5.3). vc
// applies it to the credential it verifies, and the status list client to a
// status list, which is a credential of its own. For what vc renders with, the
// digests of any object that names the resource count (Add).
package relatedresource

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/urlx"
)

// ErrMismatch is vc.ErrRelatedResourceMismatch.
var ErrMismatch = errors.New("a resource does not match a digest stated for it")

// Digests holds the digests one document states, by the resource they name (key):
// those of its relatedResource (Of), or those of any object (Add). A nil Digests
// names nothing.
type Digests map[string][]entry

// entry is one relatedResource object, or all that Add took for one resource. A
// digest member that is absent is nil.
type entry struct {
	id             string
	sri, multibase []string
}

// Of returns the digests docs state, in the JSON form as decoded: a document, and what
// else states digests for it. A resource is held to them all. The caller has established
// that the document is under the 2.0 context, which defines relatedResource.
// An entry that is no object is passed over: vcdm.CheckRelatedResources refuses
// it, before this or later in the same Verify.
func Of(docs ...map[string]interface{}) Digests {
	var items []interface{}
	for _, doc := range docs {
		items = append(items, list(doc["relatedResource"])...)
	}
	d := Digests{}
	for _, item := range items {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		id, _ := m["id"].(string)
		k := key(id)
		d[k] = append(d[k], entry{id: id, sri: digests(m, "digestSRI"), multibase: digests(m, "digestMultibase")})
	}
	return d
}

// Add adds digests the document states for the resource at url in any object with
// that id. That such an object counts is a rule of this SDK; §5.3 speaks of
// relatedResource. Those added for one resource count together, wherever they
// stand, in a carried credential too: a digestMultibase of an algorithm this SDK
// cannot compute is passed over when another digest matched. digestSRI has no
// such case.
func (d Digests) Add(url string, sri, multibase []string) {
	if len(sri)+len(multibase) == 0 {
		return
	}
	k := key(url)
	if len(d[k]) == 0 {
		d[k] = []entry{{id: url}}
	}
	e := &d[k][0]
	e.sri, e.multibase = append(e.sri, sri...), append(e.multibase, multibase...)
}

// Check holds data, the bytes read from url, to every digest the document
// states for url. Its error wraps ErrMismatch.
//
// §5.3 does not say how several digests of one resource combine. That every
// one must match is what its successor says for digestSRI (VC Data Model 2.1,
// WD-20261213, §5.3), applied here to digestMultibase too; it is not the rule
// of the SRI specification, where one match under the strongest algorithm is
// enough.
func (d Digests) Check(url string, data []byte) error {
	// One value for all entries: a document can name one resource any number of
	// times, as "url#1", "url#2", and each hash is computed once.
	r := resourceOf(data)
	for _, e := range d[key(url)] {
		if err := r.match(e); err != nil {
			return fmt.Errorf("%w: %q: %w", ErrMismatch, errtext.Clip(e.id), err)
		}
	}
	return nil
}

// CheckAgree refuses a digest that d, the statements of a document, gives a resource
// Verify reads, a @context used with jsonld or one of urls, and that no bytes have beside
// those own, its relatedResource, gives: it stands in another object. Those of own, or of
// other objects, can be alternatives and are not compared with each other. The error wraps
// ErrMismatch. A value that cannot be read is left to Check.
func (d Digests) CheckAgree(own Digests, jsonld processor.JSONLDOptions, urls []string) error {
	reads := map[string]string{} // by key
	urls = slices.Concat(urls, slices.Collect(maps.Keys(jsonld.UsedContexts())))
	slices.Sort(urls) // each is parsed once: a document can name one list for every index
	for _, url := range slices.Compact(urls) {
		reads[key(url)] = url
	}
	for _, k := range slices.Sorted(maps.Keys(reads)) {
		sums := map[string]bool{} // of own: each algorithm, and each digest after its algorithm
		for i, e := range slices.Concat(own[k], d[k]) {
			for _, v := range slices.Concat(e.sri, e.multibase) {
				for alg, read := range sumsOf(v) {
					if i < len(own[k]) {
						sums[alg] = true
						for _, s := range read {
							sums[alg+s] = true
						}
					} else if sums[alg] && !slices.ContainsFunc(read, func(s string) bool { return sums[alg+s] }) {
						return fmt.Errorf("%w: %q: no bytes match every digest the document states for it: another object with its id gives a %s digest that relatedResource does not; write the same one wherever the document names it, or put a credential that states another beside this one in a presentation", ErrMismatch, errtext.Clip(reads[k]), alg)
					}
				}
			}
		}
	}
	return nil
}

// sumsOf returns the digests by algorithm that v, of digestSRI or digestMultibase, gives.
func sumsOf(v string) map[string][]string {
	sums := map[string][]string{}
	r := resource(func(alg string, sum []byte) bool { sums[alg] = append(sums[alg], string(sum)); return true })
	_ = r.matchSRI(v)
	_, _ = r.matchMultibase(v)
	return sums
}

// CheckContexts runs Check on every @context read with jsonld, a pinned value.
// §5.3 binds a verifier for a resource it uses, so an entry that names anything
// else is not looked at.
func (d Digests) CheckContexts(jsonld processor.JSONLDOptions) error {
	if len(d) == 0 {
		return nil
	}
	used := jsonld.UsedContexts()
	for _, url := range slices.Sorted(maps.Keys(used)) {
		if err := d.Check(url, used[url]); err != nil {
			return err
		}
	}
	return nil
}

// key returns what the spellings of one URL have in common: its serialization
// by the WHATWG URL Standard, without the fragment, which no request carries. A
// digest stated for "https://EXAMPLE.org" is one for "https://example.org/", the
// form a status list is fetched by. The fragment goes first, so that no length
// of it takes the URL past the bound of urlx.Parse. What is no URL, or is still
// too long, is its own key.
func key(url string) string {
	url, _, fragment := strings.Cut(url, "#")
	parsed := url
	if fragment && url != "" && url[len(url)-1] <= ' ' {
		parsed += "#" // the URL Standard drops a space at the end of a URL, not one before "#"
	}
	u, err := urlx.Parse(parsed, "id")
	if err != nil {
		return url
	}
	return u.Href(true)
}

// digests returns the strings of a digest member, which holds one or a list. A
// value of another JSON kind counts as an empty digest, which is malformed.
func digests(m map[string]interface{}, member string) []string {
	v, stated := m[member]
	if !stated {
		return nil
	}
	var out []string
	for _, d := range list(v) {
		s, _ := d.(string)
		out = append(out, s)
	}
	return out
}

func list(v interface{}) []interface{} {
	if l, ok := v.([]interface{}); ok {
		return l
	}
	return []interface{}{v}
}

// resource tells whether it has sum as its digest by the algorithm hashes has as alg.
type resource func(alg string, sum []byte) bool

// resourceOf is the resource of the bytes data. It computes each digest at most once.
func resourceOf(data []byte) resource {
	sums := map[string][]byte{}
	return func(alg string, sum []byte) bool {
		if _, ok := sums[alg]; !ok {
			sums[alg] = hashes[alg](data)
		}
		return bytes.Equal(sum, sums[alg])
	}
}

// match holds the resource to every digest of e. A digest of an algorithm this
// SDK does not compute is passed over when another one of e matched.
func (r resource) match(e entry) error {
	matched := false
	for _, v := range e.sri {
		if err := r.matchSRI(v); err != nil {
			return err
		}
		matched = true
	}
	for _, v := range e.multibase {
		known, err := r.matchMultibase(v)
		if err != nil {
			return err
		}
		matched = matched || known
	}
	if !matched {
		return errors.New("the entry states no digest of an algorithm this SDK computes (sha2-256, sha2-384, sha2-512, sha3-256, sha3-384)")
	}
	return nil
}

// hashes are the digests this SDK computes, by the name an SRI hash expression
// has for them, or a like one.
var hashes = map[string]func(data []byte) []byte{
	"sha256":   func(b []byte) []byte { s := sha256.Sum256(b); return s[:] },
	"sha384":   func(b []byte) []byte { s := sha512.Sum384(b); return s[:] },
	"sha512":   func(b []byte) []byte { s := sha512.Sum512(b); return s[:] },
	"sha3-256": func(b []byte) []byte { s := sha3.Sum256(b); return s[:] },
	"sha3-384": func(b []byte) []byte { s := sha3.Sum384(b); return s[:] },
}

// matchSRI reads one digestSRI string: hash expressions with options, separated
// by spaces and tabs (integrity-metadata of W3C Subresource Integrity, REC
// 2016-06-23, §3.5), at least one of them, since an empty string states no
// digest. The algorithms are the three that grammar has, in any case; options
// are ignored, as §3.5 asks for one that is not known.
func (r resource) matchSRI(v string) error {
	read := false
	for expr := range strings.FieldsFuncSeq(v, func(c rune) bool { return c == ' ' || c == '\t' }) {
		read = true
		if strings.ContainsFunc(expr, func(c rune) bool { return c < '!' || c > '~' }) {
			return fmt.Errorf("digestSRI has a character its grammar does not allow: %q", errtext.Clip(expr))
		}
		hash, _, _ := strings.Cut(expr, "?")
		name, value, _ := strings.Cut(hash, "-")
		alg := strings.ToLower(name)
		switch alg {
		case "sha256", "sha384", "sha512":
		default:
			return fmt.Errorf("digestSRI has a hash expression that is not sha256-, sha384- or sha512-: %q", errtext.Clip(expr))
		}
		// The grammar allows any padding up to "==".
		got, err := base64.RawStdEncoding.DecodeString(strings.TrimSuffix(strings.TrimSuffix(value, "="), "="))
		if err != nil || len(got) != len(hashes[alg](nil)) {
			return fmt.Errorf("digestSRI has a malformed %s digest: %q", alg, errtext.Clip(expr))
		}
		if !r(alg, got) {
			return fmt.Errorf("its bytes do not have the %s digest digestSRI states", alg)
		}
	}
	if !read {
		return errors.New("digestSRI has a string that holds no hash expression")
	}
	return nil
}

// multihashAlgorithms are the hash functions this SDK computes, by multicodec
// code.
var multihashAlgorithms = map[uint64]string{
	0x12: "sha256",
	0x13: "sha512",
	0x15: "sha3-384",
	0x16: "sha3-256",
	0x20: "sha384",
}

// matchMultibase reads one digestMultibase string: a multihash in base58btc or
// base64url multibase (Controlled Identifiers 1.0 §2.4, §2.5). known is false
// for a well-formed one of an algorithm this SDK does not compute.
func (r resource) matchMultibase(v string) (known bool, err error) {
	code, digest, err := decodeMultihash(v)
	if err != nil {
		return false, fmt.Errorf("digestMultibase is malformed: %w", err)
	}
	alg, known := multihashAlgorithms[code]
	if known && !r(alg, digest) {
		return true, fmt.Errorf("its bytes do not have the %s digest digestMultibase states", alg)
	}
	return known, nil
}

// maxMultihashBytes is above the 64-byte digest of the longest algorithm in
// use and its header. A longer base58 value is refused before it is decoded,
// which takes time quadratic in the length.
const maxMultihashBytes = 80

// decodeMultihash returns the hash function code and the digest of a multibase
// multihash.
func decodeMultihash(s string) (code uint64, digest []byte, err error) {
	var raw []byte
	switch {
	case strings.HasPrefix(s, "z"):
		raw, err = verificationmethod.DecodeMultibase(s, maxMultihashBytes)
	case strings.HasPrefix(s, "u"):
		// Strict refuses non-zero pad bits; it skips CR and LF, which
		// base64url has not (RFC 4648 §3.3).
		if strings.ContainsAny(s, "\r\n") {
			return 0, nil, errors.New("line break in base64url")
		}
		raw, err = base64.RawURLEncoding.Strict().DecodeString(s[1:])
	default:
		return 0, nil, errors.New(`not base58btc ("z") or base64url ("u") multibase`)
	}
	if err != nil {
		return 0, nil, err
	}
	code, raw, ok := cutVarint(raw)
	size, digest, sized := cutVarint(raw)
	if !ok || !sized || size != uint64(len(digest)) {
		return 0, nil, errors.New("not a multihash")
	}
	return code, digest, nil
}

// cutVarint takes the unsigned varint b starts with, which multiformats wants
// in its shortest form.
func cutVarint(b []byte) (v uint64, rest []byte, ok bool) {
	v, n := binary.Uvarint(b)
	if n <= 0 || (n > 1 && b[n-1] == 0) {
		return 0, nil, false
	}
	return v, b[n:], true
}
