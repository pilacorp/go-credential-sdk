package cose

import (
	"bytes"
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// label is one label of a header map (RFC 9052 §3: label = int / tstr),
// kept in 16 bytes so a map of many labels costs one slice for the
// uniqueness check, not a Go map entry each.
type label struct {
	major byte   // majorUint, majorNint or majorText
	moved bool   // text only: v points into the joined chunks, not the map
	entry uint32 // position in the map, for the duplicate error
	v     uint64 // the integer's argument, or the text's offset<<32 | length
}

// labelSet collects the labels of one header map and finds a repeated one.
type labelSet struct {
	src    []byte // the encoded map: text labels point into it
	joined []byte // indefinite-length text labels, joined
	labels []label
}

func (s *labelSet) text(l label) []byte {
	buf := s.src
	if l.moved {
		buf = s.joined
	}
	off, n := l.v>>32, l.v&math.MaxUint32
	return buf[off : off+n]
}

func (s *labelSet) compare(a, b label) int {
	if c := cmp.Compare(a.major, b.major); c != 0 {
		return c
	}
	if a.major == majorText {
		return bytes.Compare(s.text(a), s.text(b))
	}
	return cmp.Compare(a.v, b.v)
}

// key is the label as fxamacker/cbor reports a map key: uint64, int64 or
// string.
func (s *labelSet) key(l label) interface{} {
	switch l.major {
	case majorUint:
		return l.v
	case majorNint:
		if l.v < 1<<63 {
			return -1 - int64(l.v)
		}
		return intText(head{major: majorNint, arg: l.v})
	}
	return string(s.text(l))
}

// duplicate returns the error for the first entry whose label an earlier
// entry already has, as fxamacker/cbor's DupMapKeyEnforcedAPF reports it,
// or nil. RFC 9052 §3: "Labels in each of the maps MUST be unique".
func (s *labelSet) duplicate() error {
	slices.SortFunc(s.labels, func(a, b label) int {
		if c := s.compare(a, b); c != 0 {
			return c
		}
		return cmp.Compare(a.entry, b.entry)
	})
	var dup *label
	for i := 1; i < len(s.labels); i++ {
		if s.compare(s.labels[i-1], s.labels[i]) == 0 && (dup == nil || s.labels[i].entry < dup.entry) {
			dup = &s.labels[i]
		}
	}
	if dup == nil {
		return nil
	}
	return &cbor.DupMapKeyError{Key: s.key(*dup), Index: int(dup.entry)}
}

// scanHeaderMap walks the header map m, which Wellformed accepted, and
// calls visit with each label and the encoded value under it. A label that
// is neither an int nor a tstr, or a repeated label, is refused. Values are
// not decoded unless visit decodes them, so an unsigned header of many
// entries costs no Go value per entry.
func scanHeaderMap(m []byte, what string, visit func(l label, value []byte) error) error {
	return scanLabelMap(m, what, "RFC 9052 §3", visit)
}

// scanLabelMap is scanHeaderMap for any map whose labels are int / tstr;
// labelRule names the rule that says so in the error.
func scanLabelMap(m []byte, what, labelRule string, visit func(l label, value []byte) error) error {
	h := readHead(m, 0)
	if h.major != majorMap {
		return fmt.Errorf("%s must be a map, got %s", what, itemName(h))
	}
	if uint64(len(m)) > math.MaxUint32 {
		return fmt.Errorf("%s is over 4 GiB", what)
	}
	s := labelSet{src: m}
	if !h.indefinite {
		s.labels = make([]label, 0, h.arg)
	}
	off := h.size
	for entry := uint32(0); ; entry++ {
		if h.indefinite && m[off] == cborBreak || !h.indefinite && uint64(entry) == h.arg {
			break
		}
		lh := readHead(m, off)
		l := label{major: lh.major, entry: entry}
		switch lh.major {
		case majorUint, majorNint:
			l.v = lh.arg
			off += lh.size
		case majorText:
			start := off + lh.size
			var text []byte
			text, off = readString(m, off)
			if !utf8.Valid(text) {
				return fmt.Errorf("%s: the label of entry %d is not valid UTF-8", what, entry)
			}
			if lh.indefinite {
				l.moved, start = true, len(s.joined)
				s.joined = append(s.joined, text...)
			}
			l.v = uint64(start)<<32 | uint64(len(text))
		default:
			return fmt.Errorf("%s: the label of entry %d is %s; %s allows an integer or a text string",
				what, entry, itemName(lh), labelRule)
		}
		end := skipItem(m, off)
		if err := visit(l, m[off:end]); err != nil {
			return err
		}
		off = end
		s.labels = append(s.labels, l)
	}
	if err := s.duplicate(); err != nil {
		return errtext.CBOR("decode "+what, err)
	}
	return nil
}

// errNoProtectedAlg refuses a COSE_Sign1 whose alg is not authenticated.
var errNoProtectedAlg = fmt.Errorf("protected header has no alg (RFC 9052 §3.1)")

// processedLabels are the protected-header labels this implementation
// processes. crit may list only these (RFC 9052 §3.1).
var processedLabels = [...]int{HeaderAlg, HeaderCrit, HeaderContentType, HeaderKid, HeaderCWTClaims, HeaderTyp}

func isProcessed(n uint64) bool {
	return slices.Contains(processedLabels[:], int(min(n, math.MaxInt32)))
}

// checkHeaderSize refuses a header bucket whose encoded map is over
// jws.MaxHeaderBytes, the bound the SDK puts on a decoded JOSE header, before
// any label is scanned. RFC 9052 sets no bound; a header that names an
// algorithm, a key and a type needs a few hundred bytes, and every label of
// a bucket is collected and sorted to find a repeated one.
func checkHeaderSize(m []byte, what string) error {
	if len(m) > jws.MaxHeaderBytes {
		return fmt.Errorf("%s is %d bytes, over the %d-byte bound", what, len(m), jws.MaxHeaderBytes)
	}
	return nil
}

// decodeProtected reads the protected header (RFC 9052 §3), the content of
// the protected bstr: empty, or a header map. Only the labels in
// processedLabels are read; any other label is ignored, as VC-JOSE-COSE
// §3.3.3 requires. hasKid reports whether kid (label 4) is present.
//
// alg must be here: RFC 9052 §3.1 says it "MUST be authenticated where the
// ability to do so exists", and a COSE_Sign1 can authenticate it. An empty
// protected header has no alg and is refused with the rest.
func decodeProtected(data []byte) (p Protected, hasKid bool, err error) {
	if err := checkHeaderSize(data, "protected header"); err != nil {
		return Protected{}, false, err
	}
	if len(data) == 0 {
		return Protected{}, false, errNoProtectedAlg
	}
	if err := decMode.Wellformed(data); err != nil {
		return Protected{}, false, errtext.CBOR("decode protected header", err)
	}
	var present []uint64
	var crit []byte
	err = scanHeaderMap(data, "protected header", func(l label, v []byte) error {
		if l.major != majorUint || !isProcessed(l.v) {
			return nil
		}
		present = append(present, l.v)
		var err error
		switch l.v {
		case HeaderAlg:
			p.Alg, err = decodeAlg(v)
		case HeaderCrit:
			crit = v
		case HeaderContentType:
			p.ContentType, err = decodeTextOrInt(v, "content type (label 3)", true)
		case HeaderKid:
			p.Kid, err = decodeKid(v)
			hasKid = true
		case HeaderCWTClaims:
			// A claim of the wrong type is a malformed token, as on the JWT
			// routes, so callers can tell it apart with errors.Is.
			if p.Claims, err = decodeCWTClaims(v); err != nil {
				err = fmt.Errorf("%w: %w", err, jose.ErrMalformed)
			}
		case HeaderTyp:
			p.Typ, err = decodeTextOrInt(v, "typ (label 16)", false)
		}
		return err
	})
	if err != nil {
		return Protected{}, false, err
	}
	if !slices.Contains(present, HeaderAlg) {
		return Protected{}, false, errNoProtectedAlg
	}
	// RFC 9052 §3.1: every label crit lists must be present in the protected
	// bucket and processed by this implementation.
	if crit != nil {
		if err := validateCrit(crit, present); err != nil {
			return Protected{}, false, err
		}
	}
	return p, hasKid, nil
}

// unprotected is what Parse1 reads from the unprotected bucket.
type unprotected struct {
	kid          string
	hasCWTClaims bool // label 15 is present, a map; its claims are not decoded
}

// decodeUnprotected reads the unprotected header (RFC 9052 §3): its kid, if
// any, and whether it carries CWT Claims. Labels and their uniqueness are
// checked as in the protected header; values are left as bytes except kid's.
// alg, crit and typ may not be here (RFC 9052 §3.1, RFC 9596 §2).
func decodeUnprotected(m []byte) (u unprotected, err error) {
	if err := checkHeaderSize(m, "unprotected header"); err != nil {
		return unprotected{}, err
	}
	err = scanHeaderMap(m, "unprotected header", func(l label, v []byte) error {
		if l.major != majorUint {
			return nil
		}
		switch l.v {
		case HeaderAlg:
			return fmt.Errorf("alg (label 1) is in the unprotected header; RFC 9052 §3.1 requires it authenticated, in the protected one")
		case HeaderCrit:
			return fmt.Errorf("crit (label 2) is in the unprotected header; RFC 9052 §3.1 requires it in the protected one")
		case HeaderTyp:
			return fmt.Errorf("typ (label 16) is in the unprotected header; RFC 9596 §2 requires it in the protected one")
		case HeaderKid:
			var err error
			u.kid, err = decodeKid(v)
			return err
		case HeaderCWTClaims:
			// RFC 9597 §2 types the value a map of claims. Its claims are
			// still not read: an unprotected one bounds nothing.
			if h := readHead(v, 0); h.major != majorMap {
				return fmt.Errorf("CWT Claims (label 15) in the unprotected header must be a map (RFC 9597 §2), got %s: %w", itemName(h), jose.ErrMalformed)
			}
			u.hasCWTClaims = true
		}
		return nil
	})
	if err != nil {
		return unprotected{}, err
	}
	return u, nil
}

// decodeCWTClaims reads the value of label 15, a map of claims (RFC 9597
// §2), by the types RFC 8392 §4 registers for the claims the SDK reads: iss
// a text string, aud a text string or an array of them (§3.1.3), exp, nbf
// and iat an integer or a floating-point number.
// RFC 8392 §5: claim values "MUST NOT be prefixed with any CBOR tag", tag 1
// on a NumericDate included (§2). Any other claim is ignored (RFC 8392 §3).
func decodeCWTClaims(v []byte) (*CWTClaims, error) {
	const what = "CWT Claims (label 15)"
	c := &CWTClaims{}
	err := scanLabelMap(v, what, "RFC 9597 §2", func(l label, cv []byte) error {
		if l.major != majorUint {
			return nil
		}
		var err error
		switch l.v {
		case ClaimIss:
			c.Iss, err = decodeClaimText(cv, "iss (1)", "RFC 8392 §4")
			c.HasIss = true
		case ClaimAud:
			c.Aud, err = decodeClaimAud(cv)
			c.HasAud = true
		case ClaimExp:
			c.Exp, err = decodeNumericDate(cv, "exp (4)")
		case ClaimNbf:
			c.Nbf, err = decodeNumericDate(cv, "nbf (5)")
		case ClaimIat:
			c.Iat, err = decodeNumericDate(cv, "iat (6)")
		}
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// decodeClaimText reads a claim that rule, the section that types it, makes a
// text string.
func decodeClaimText(v []byte, claim, rule string) (string, error) {
	if h := readHead(v, 0); h.major != majorText {
		return "", fmt.Errorf("%s must be a text string (%s), got %s", claim, rule, itemName(h))
	}
	text, _ := readString(v, 0)
	if !utf8.Valid(text) {
		return "", fmt.Errorf("%s is not valid UTF-8", claim)
	}
	return string(text), nil
}

// decodeClaimAud reads aud, a text string or an array of text strings
// (RFC 8392 §3.1.3), as its values. An empty array is kept: it names no
// verifier, which the reader refuses.
func decodeClaimAud(v []byte) ([]string, error) {
	h := readHead(v, 0)
	if h.major == majorText {
		s, err := decodeClaimText(v, "aud (3)", "RFC 8392 §3.1.3")
		return []string{s}, err
	}
	if h.major != majorArray {
		return nil, fmt.Errorf("aud (3) must be a text string or an array of text strings (RFC 8392 §3.1.3), got %s", itemName(h))
	}
	var aud []string
	off := h.size
	for n := uint64(0); h.indefinite && v[off] != cborBreak || !h.indefinite && n < h.arg; n++ {
		end := skipItem(v, off)
		s, err := decodeClaimText(v[off:end], "aud (3) element", "RFC 8392 §3.1.3")
		if err != nil {
			return nil, err
		}
		aud = append(aud, s)
		off = end
	}
	return aud, nil
}

// decodeNumericDate reads a NumericDate claim: an integer or a
// floating-point number (RFC 8392 §2, §4). A value outside the int64 range is
// refused here in either form, NaN included, so one value never parses as an
// integer and fails as a float or the reverse. Whether a value in range is a
// usable time is the reader's check, as for a JWT NumericDate.
func decodeNumericDate(v []byte, claim string) (NumericDate, error) {
	h := readHead(v, 0)
	switch {
	case h.major == majorUint && h.arg <= math.MaxInt64:
		return IntDate(int64(h.arg)), nil
	case h.major == majorNint && h.arg <= math.MaxInt64:
		return IntDate(-1 - int64(h.arg)), nil
	case h.major == majorUint, h.major == majorNint:
		return NumericDate{}, fmt.Errorf("%s %s is out of range", claim, intText(h))
	case h.major == majorSimple && h.size > 2: // ai 25, 26, 27: half, single, double
		var f float64
		if err := decMode.Unmarshal(v, &f); err != nil {
			return NumericDate{}, errtext.CBOR(claim, err)
		}
		if math.IsNaN(f) || f < math.MinInt64 || f >= -math.MinInt64 {
			return NumericDate{}, fmt.Errorf("%s %v is out of range", claim, f)
		}
		return FloatDate(f), nil
	case h.major == majorTag:
		return NumericDate{}, fmt.Errorf("%s is tagged; RFC 8392 §5 forbids a tag on a claim value, tag 1 included", claim)
	}
	return NumericDate{}, fmt.Errorf("%s must be an integer or a floating-point number (RFC 8392 §4), got %s", claim, itemName(h))
}

// TypIs reports whether typ, a COSE typ (label 16) read as text, names
// mediaType, a full media type such as "application/vc+cose". RFC 9596 §2
// gives typ the syntax of a content type (RFC 9052 §3.1): "a media type name
// [MediaTypes] and MAY include media type parameters". So type/subtype must
// be written in full and compare ignoring ASCII case (RFC 6838 §4.2), and
// parameters after ';' are ignored. Whitespace is allowed only where RFC 9110
// §5.6.6 puts OWS, before a ';': "application/vc+cose " with no parameter is
// no media type. Unlike a JWS typ (RFC 7515 §4.1.9), a
// COSE typ has no form that leaves "application/" out, so "vc+cose" alone is
// no media type and does not match. The vc+cose, vp+cose and enveloped
// vc+cose readers all decide with it.
func TypIs(typ, mediaType string) bool {
	name, _, hasParams := strings.Cut(typ, ";")
	if hasParams {
		name = strings.TrimRight(name, " \t") // OWS before ';' (RFC 9110 §5.6.6)
	}
	if name == "" || len(name) != len(mediaType) {
		return false
	}
	for i := 0; i < len(name); i++ {
		if lowerASCII(name[i]) != lowerASCII(mediaType[i]) {
			return false
		}
	}
	return true
}

// lowerASCII folds an ASCII letter only, so a non-ASCII typ cannot match
// through Unicode case folding (U+212A KELVIN SIGN and "k").
func lowerASCII(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// decodeAlg reads alg (label 1): int / tstr (RFC 9052 §3.1). The SDK
// verifies only the ES256 and ES256K identifiers, so a tstr algorithm is
// refused here rather than carried on.
func decodeAlg(v []byte) (int, error) {
	h := readHead(v, 0)
	switch h.major {
	case majorUint:
		if h.arg <= math.MaxInt32 {
			return int(h.arg), nil
		}
	case majorNint:
		if h.arg < math.MaxInt32 {
			return -1 - int(h.arg), nil
		}
	case majorText:
		return 0, fmt.Errorf("alg (label 1) is a text string; this SDK verifies ES256 (%d) and ES256K (%d) only", AlgES256, AlgES256K)
	default:
		return 0, fmt.Errorf("alg (label 1) must be an integer or a text string, got %s", itemName(h))
	}
	return 0, fmt.Errorf("alg (label 1) %s is no algorithm this SDK verifies; it verifies ES256 (%d) and ES256K (%d) only", intText(h), AlgES256, AlgES256K)
}

// decodeKid reads kid (label 4), which RFC 9052 §3.1 types bstr.
func decodeKid(v []byte) (string, error) {
	if h := readHead(v, 0); h.major != majorBytes {
		return "", fmt.Errorf("kid (label 4) must be a byte string, got %s", itemName(h))
	}
	kid, _ := readString(v, 0)
	return string(kid), nil
}

// decodeTextOrInt reads a value typed tstr / int (content type, RFC 9052
// §3.1 CDDL) or tstr / uint (typ, RFC 9596 §2). An integer, a CoAP
// Content-Format, is kept as its decimal text.
func decodeTextOrInt(v []byte, what string, signed bool) (string, error) {
	h := readHead(v, 0)
	switch {
	case h.major == majorText:
		text, _ := readString(v, 0)
		if !utf8.Valid(text) {
			return "", fmt.Errorf("%s is not valid UTF-8", what)
		}
		return string(text), nil
	case h.major == majorUint, h.major == majorNint && signed:
		return intText(h), nil
	}
	want := "a text string or an unsigned integer"
	if signed {
		want = "a text string or an integer"
	}
	return "", fmt.Errorf("%s must be %s, got %s", what, want, itemName(h))
}

// validateCrit enforces RFC 9052 §3.1 for crit: a non-empty array of labels,
// each present in the protected bucket and processed by this implementation.
// A tstr or negative label is never processed here, so listing one is
// refused.
func validateCrit(v []byte, present []uint64) error {
	h := readHead(v, 0)
	if h.major != majorArray {
		return fmt.Errorf("crit (label 2): must be an array of labels, got %s", itemName(h))
	}
	off, n := h.size, 0
	for ; h.indefinite && v[off] != cborBreak || !h.indefinite && uint64(n) < h.arg; n++ {
		eh := readHead(v, off)
		switch eh.major {
		case majorUint:
			if !isProcessed(eh.arg) {
				return fmt.Errorf("crit (label 2): label %q is not processed by this implementation", intText(eh))
			}
			if !slices.Contains(present, eh.arg) {
				return fmt.Errorf("crit (label 2): label %d is listed but not present in the protected header", eh.arg)
			}
		case majorNint:
			return fmt.Errorf("crit (label 2): label %q is not processed by this implementation", intText(eh))
		case majorText:
			text, _ := readString(v, off)
			return fmt.Errorf("crit (label 2): label %q is not processed by this implementation", errtext.Clip(string(text)))
		default:
			return fmt.Errorf("crit (label 2): must be an array of labels, entry %d is %s", n, itemName(eh))
		}
		off = skipItem(v, off)
	}
	if n == 0 {
		return fmt.Errorf("crit (label 2): empty array is not valid (RFC 9052 §3.1)")
	}
	return nil
}

// ProtectedHeadLen is how many leading bytes of a message ProtectedEnd needs:
// the heads of the tag, the array and the protected bstr, each at most 9
// bytes (RFC 8949 §3).
const ProtectedHeadLen = 27

// ProtectedEnd returns how many leading bytes of a COSE_Sign1 message hold
// its protected header, so a reader that needs only the header decodes no
// more. head is the message's first ProtectedHeadLen bytes, or all of it if
// shorter. ok is false when head is not tag 18 over an array of 4 whose first
// element is a definite-length bstr; Parse1 then says why.
func ProtectedEnd(head []byte) (end int, ok bool) {
	_, end, ok = protectedSpan(head)
	return end, ok
}

// ReadProtected reads the protected header of a COSE_Sign1 message from its
// first bytes, at least the ProtectedEnd of them, by the rules Parse1 reads
// it with. Nothing after the protected bstr is read or checked: a caller that
// needs the message parses it with Parse1.
func ReadProtected(prefix []byte) (Protected, error) {
	start, end, ok := protectedSpan(prefix)
	if !ok || end > len(prefix) {
		return Protected{}, fmt.Errorf("COSE_Sign1 ends before its protected header does")
	}
	p, _, err := decodeProtected(prefix[start:end])
	return p, err
}

// protectedSpan finds the content of the protected bstr in the first bytes of
// a COSE_Sign1 message, which Wellformed has not seen: each head is checked
// to fit before it is read.
func protectedSpan(data []byte) (start, end int, ok bool) {
	tag, ok := readHeadWithin(data, 0)
	if !ok || tag.major != majorTag || tag.arg != 18 {
		return 0, 0, false
	}
	off := tag.size
	arr, ok := readHeadWithin(data, off)
	if !ok || arr.major != majorArray || !arr.indefinite && arr.arg != 4 {
		return 0, 0, false
	}
	off += arr.size
	prot, ok := readHeadWithin(data, off)
	if !ok || prot.major != majorBytes || prot.indefinite {
		return 0, 0, false
	}
	start = off + prot.size
	if prot.arg > uint64(math.MaxInt-start) {
		return 0, 0, false
	}
	return start, start + int(prot.arg), true
}
