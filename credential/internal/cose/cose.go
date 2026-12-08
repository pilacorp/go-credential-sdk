// Package cose implements the COSE_Sign1 structure (RFC 9052 §4.4) for
// securing Verifiable Credentials and Presentations per W3C VC-JOSE-COSE.
//
// It builds on github.com/fxamacker/cbor/v2 (already a dependency of the root
// module) and handles only what the credential layer needs: ES256 / ES256K
// signing and verification with an attached JSON payload.
package cose

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"

	"github.com/fxamacker/cbor/v2"
	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// COSE header labels (RFC 9052 §3.1, IANA COSE Header Parameters).
const (
	HeaderAlg         = 1
	HeaderCrit        = 2 // Critical headers (RFC 9052 §3.1)
	HeaderContentType = 3
	HeaderKid         = 4
	HeaderCWTClaims   = 15 // CWT Claims, RFC 9597 §2
	HeaderTyp         = 16 // CoAP Content-Format / "typ" per RFC 9596
)

// Claim keys of a CWT Claims header (RFC 8392 §3.1) the SDK reads.
const (
	ClaimIss = 1
	ClaimAud = 3
	ClaimExp = 4
	ClaimNbf = 5
	ClaimIat = 6
)

// COSE algorithm identifiers (IANA COSE Algorithms).
const (
	AlgES256  = -7  // ECDSA w/ SHA-256, P-256
	AlgES256K = -47 // ECDSA w/ SHA-256, secp256k1 (RFC 8812)
)

// Protected carries the protected header parameters the credential layer
// uses. Sign1 writes exactly these; a parsed header may carry other labels,
// which are ignored (VC-JOSE-COSE §3.3.3). A content type or typ sent as an
// integer (a CoAP Content-Format) is kept as its decimal text.
type Protected struct {
	Alg         int        // Label 1: algorithm identifier
	ContentType string     // Label 3: e.g. "application/vc"
	Kid         string     // Label 4: verification method DID URL
	Claims      *CWTClaims // Label 15: nil when absent
	Typ         string     // Label 16: e.g. "application/vc+cose"
}

// CWTClaims are the claims of a CWT Claims header parameter (label 15,
// RFC 9597 §2) the SDK reads: iss (1), aud (3), exp (4), nbf (5) and iat (6)
// of RFC 8392 §3.1. A time is a NumericDate, zero when absent; aud is its
// values, one for a single string. Other claims are not understood and are
// ignored (RFC 8392 §3).
type CWTClaims struct {
	Iss           string
	HasIss        bool
	Aud           []string
	HasAud        bool
	Exp, Nbf, Iat NumericDate
}

// NumericDate is a CWT NumericDate (RFC 8392 §2): seconds since the epoch,
// an integer or a floating-point number, and nothing else. The zero
// NumericDate is an absent claim.
type NumericDate struct {
	form numericForm
	i    int64
	f    float64
}

type numericForm uint8

const (
	absentDate numericForm = iota
	intDate
	floatDate
)

// IntDate is the NumericDate of a whole number of seconds.
func IntDate(seconds int64) NumericDate { return NumericDate{form: intDate, i: seconds} }

// FloatDate is the NumericDate of a floating-point number of seconds.
func FloatDate(seconds float64) NumericDate { return NumericDate{form: floatDate, f: seconds} }

// Present reports whether the claim is present.
func (d NumericDate) Present() bool { return d.form != absentDate }

// Value is the date as a decoded JWT payload holds a NumericDate: int64 or
// float64, nil when absent.
func (d NumericDate) Value() interface{} {
	switch d.form {
	case intDate:
		return d.i
	case floatDate:
		return d.f
	}
	return nil
}

// encode returns the claims as the CBOR map of label 15.
func (c *CWTClaims) encode() map[int]interface{} {
	m := make(map[int]interface{}, 5)
	if c.HasIss {
		m[ClaimIss] = c.Iss
	}
	if c.HasAud {
		// No SDK signer sets aud yet; tests build audience-bound CWTs here.
		// A nil slice would encode as CBOR null, which no CWT reader takes
		// as an aud (RFC 8392 §3.1.3); an empty aud is an empty array.
		aud := c.Aud
		if aud == nil {
			aud = []string{}
		}
		m[ClaimAud] = aud
	}
	for key, d := range map[int]NumericDate{ClaimExp: c.Exp, ClaimNbf: c.Nbf, ClaimIat: c.Iat} {
		if d.Present() {
			m[key] = d.Value()
		}
	}
	return m
}

// encode serialises the protected header as a deterministic CBOR map.
// The W3C test vectors use integer-keyed maps in canonical order (1, 3, 4, 16).
func (p Protected) encode() ([]byte, error) {
	m := make(map[int]interface{}, 4)
	m[HeaderAlg] = p.Alg
	if p.ContentType != "" {
		m[HeaderContentType] = p.ContentType
	}
	if p.Kid != "" {
		// W3C test vectors encode kid as a bstr (CBOR byte string).
		m[HeaderKid] = []byte(p.Kid)
	}
	if p.Claims != nil {
		m[HeaderCWTClaims] = p.Claims.encode()
	}
	if p.Typ != "" {
		m[HeaderTyp] = p.Typ
	}
	return encMode.Marshal(m)
}

// SignFunc signs a SHA-256 digest and returns the signature as 64-byte r||s.
// The credential layer passes signerkey.Accept's result, which trims a
// recovery id and folds s low.
type SignFunc func(digest []byte) ([]byte, error)

// cborSign1 is the array Sign1 writes inside tag 18: [protected,
// unprotected, payload, signature] (RFC 9052 §4.2).
type cborSign1 struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected map[int]interface{}
	Payload     []byte
	Signature   []byte
}

// Message is a parsed COSE_Sign1. Payload and the bytes it verifies with are
// views of the input, which the caller must not change while it holds the
// Message.
type Message struct {
	Protected Protected
	Payload   []byte // nil when the payload is detached

	// UnprotectedKid is the kid of the unsigned bucket. RFC 9052 §3 reads a
	// parameter from it only when the protected bucket does not carry it.
	UnprotectedKid string

	hasProtectedKid bool
	protected       []byte // the protected bstr's content, as signed
	signature       []byte
}

// Kid is the key ID the message names. VC-JOSE-COSE §4.1.1 puts kid in "the
// COSE Header", which RFC 9052 §3 splits into two buckets: the protected kid
// is used, and the unprotected one only when the protected bucket has none
// (protected wins when both are present). An unprotected kid is not signed,
// so it is a hint: the key it names is still bound to the payload's signer
// and purpose (signerkey.Verify) before any signature is accepted.
func (m *Message) Kid() string {
	if m.hasProtectedKid {
		return m.Protected.Kid
	}
	return m.UnprotectedKid
}

// Verify checks the signature with key, under an alg in allowedAlgs.
func (m *Message) Verify(key *ecdsa.PublicKey, allowedAlgs []int) error {
	if !slices.Contains(allowedAlgs, m.Protected.Alg) {
		return fmt.Errorf("COSE alg %d is not in the allowed set %v", m.Protected.Alg, allowedAlgs)
	}
	digest := sigStructureDigest(m.protected, m.Payload)
	return verifyECDSA(key, digest[:], m.signature)
}

// Sign1 builds a COSE_Sign1 message: CBOR tag 18 wrapping
// [protectedBytes, {}, payload, signature].
//
// The signing follows RFC 9052 §4.4: Sig_structure = ["Signature1",
// protectedBytes, externalAAD, payload], then SHA-256 of the CBOR-encoded
// Sig_structure, then ECDSA sign the digest.
func Sign1(prot Protected, payload []byte, sign SignFunc) ([]byte, error) {
	protBytes, err := prot.encode()
	if err != nil {
		return nil, fmt.Errorf("encode protected header: %w", err)
	}

	digest := sigStructureDigest(protBytes, payload)

	sig, err := sign(digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if len(sig) != 64 {
		return nil, fmt.Errorf("signature must be 64 bytes (r||s), got %d", len(sig))
	}

	msg := cbor.Tag{
		Number:  18,
		Content: cborSign1{Protected: protBytes, Unprotected: map[int]interface{}{}, Payload: payload, Signature: sig},
	}
	return encMode.Marshal(msg)
}

// Placeholder is the message Sign1 would build for prot and payload, with a
// zero signature of the final 64-byte size. A builder parses it back before
// resolving the signer's key, so a payload or header the parser refuses is
// refused before any DID is resolved. prot may be provisional: the signed
// message carries the alg and kid of the key resolved after this check.
func Placeholder(prot Protected, payload []byte) ([]byte, error) {
	return Sign1(prot, payload, func([]byte) ([]byte, error) { return make([]byte, 64), nil })
}

// Parse1 parses a COSE_Sign1 message (RFC 9052 §4.2) without verifying the
// signature: tag 18 over [protected bstr, unprotected map, payload bstr or
// nil, signature bstr]. Both header buckets are held to RFC 9052 §3: labels
// are ints or tstrs, unique within their map, and crit is protected. The
// unprotected values are not decoded, but for kid and the type of label 15.
//
// CWT Claims (label 15) are read from the protected bucket only. RFC 9597 §2
// RECOMMENDS that bucket and allows the parameter "only once in either the
// protected or unprotected header", so a message carrying it in both is
// refused. An unprotected one must be a map, the type §2 gives it, and its
// claims are not decoded: RFC 9597 §1 says recipients
// "MUST NOT use the information in the CWT Claims header parameter beyond
// the integrity protection or authentication afforded to" it, and the
// unprotected bucket has none, so an unsigned iat cannot answer the
// soft-revocation check and an unsigned exp bounds nothing.
func Parse1(data []byte) (*Message, error) {
	parts, err := splitSign1(data)
	if err != nil {
		return nil, err
	}
	m := &Message{Payload: parts.payload, protected: parts.protected, signature: parts.signature}
	if m.Protected, m.hasProtectedKid, err = decodeProtected(parts.protected); err != nil {
		return nil, err
	}
	unprot, err := decodeUnprotected(parts.unprotected)
	if err != nil {
		return nil, err
	}
	if unprot.hasCWTClaims && m.Protected.Claims != nil {
		return nil, fmt.Errorf("CWT Claims (label 15) is in both header buckets; RFC 9597 §2 allows it in one: %w", jose.ErrMalformed)
	}
	m.UnprotectedKid = unprot.kid
	return m, nil
}

// sign1Parts are the four elements of a COSE_Sign1, as views of the message.
type sign1Parts struct {
	protected   []byte // content of the protected bstr
	unprotected []byte // the unprotected map, encoded
	payload     []byte // nil when detached
	signature   []byte
}

// splitSign1 checks data is one well-formed CBOR item, tag 18 over a
// four-element array of the types RFC 9052 §4.2 gives, and returns the
// elements without copying them.
func splitSign1(data []byte) (sign1Parts, error) {
	if len(data) == 0 {
		return sign1Parts{}, fmt.Errorf("empty COSE_Sign1 input")
	}
	if err := decMode.Wellformed(data); err != nil {
		return sign1Parts{}, decodeError("decode COSE_Sign1", err)
	}
	h := readHead(data, 0)
	if h.major != majorTag || h.arg != 18 {
		return sign1Parts{}, fmt.Errorf("expected CBOR tag 18 (COSE_Sign1), got %s", itemName(h))
	}
	off := h.size
	h = readHead(data, off)
	if h.major != majorArray || !h.indefinite && h.arg != 4 {
		return sign1Parts{}, fmt.Errorf("COSE_Sign1 must be an array of 4 elements")
	}
	off += h.size
	var elem [4][]byte
	for i := range elem {
		if h.indefinite && data[off] == cborBreak {
			return sign1Parts{}, fmt.Errorf("COSE_Sign1 must be an array of 4 elements")
		}
		end := skipItem(data, off)
		elem[i], off = data[off:end], end
	}
	if h.indefinite && data[off] != cborBreak {
		return sign1Parts{}, fmt.Errorf("COSE_Sign1 must be an array of 4 elements")
	}

	var parts sign1Parts
	if readHead(elem[0], 0).major != majorBytes {
		return sign1Parts{}, fmt.Errorf("COSE_Sign1 protected header must be a byte string")
	}
	parts.protected, _ = readString(elem[0], 0)
	parts.unprotected = elem[1] // decodeUnprotected checks it is a map
	switch {
	case elem[2][0] == cborNull:
	case readHead(elem[2], 0).major == majorBytes:
		parts.payload, _ = readString(elem[2], 0)
	default:
		return sign1Parts{}, fmt.Errorf("COSE_Sign1 payload must be a byte string or nil")
	}
	if readHead(elem[3], 0).major != majorBytes {
		return sign1Parts{}, fmt.Errorf("COSE_Sign1 signature must be a byte string")
	}
	parts.signature, _ = readString(elem[3], 0)
	return parts, nil
}

// decodeError reports a CBOR decode failure. cbor.DupMapKeyError prints the
// key raw, and the key comes from the input: a megabyte key or control bytes
// would reach the caller's logs, so it is quoted and clipped here, as the JSON
// routes quote input with errtext. The cbor error stays reachable through
// errors.As.
func decodeError(what string, err error) error {
	var dup *cbor.DupMapKeyError
	if errors.As(err, &dup) {
		return &clippedError{
			msg:   fmt.Sprintf("%s: duplicate map key %q at entry %d", what, errtext.Clip(fmt.Sprint(dup.Key)), dup.Index),
			cause: err,
		}
	}
	return fmt.Errorf("%s: %w", what, err)
}

// clippedError is an error whose text is written apart from its cause, so the
// cause's own text, which may echo input raw, is not printed.
type clippedError struct {
	msg   string
	cause error
}

func (e *clippedError) Error() string { return e.msg }
func (e *clippedError) Unwrap() error { return e.cause }

// IsCOSESign1 reports whether data starts with the head of CBOR tag 18, the
// tag of a COSE_Sign1 (RFC 9052 §4.2). It routes input and judges nothing
// after the tag: Parse1 alone decides whether the rest is a COSE_Sign1, an
// indefinite-length array included. No JSON or JWT starts with a tag head.
func IsCOSESign1(data []byte) bool {
	h, ok := readHeadWithin(data, 0)
	return ok && h.major == majorTag && !h.indefinite && h.arg == 18
}

// sigStructureDigest is the SHA-256 of the Sig_structure of RFC 9052 §4.4
// for a COSE_Sign1: "Signature1", the protected bstr, an empty external AAD
// and the payload, in the deterministic encoding §9 asks for. It is written
// straight into the hash, so the payload, which can be large, is not copied.
func sigStructureDigest(protected, payload []byte) [sha256.Size]byte {
	h := sha256.New()
	var head [9]byte
	h.Write(append(head[:0], majorArray<<5|4, majorText<<5|byte(len(sigContext))))
	io.WriteString(h, sigContext)
	h.Write(appendHead(head[:0], majorBytes, uint64(len(protected))))
	h.Write(protected)
	h.Write(append(head[:0], majorBytes<<5)) // external_aad: empty bstr
	h.Write(appendHead(head[:0], majorBytes, uint64(len(payload))))
	h.Write(payload)
	var digest [sha256.Size]byte
	h.Sum(digest[:0])
	return digest
}

// sigContext is the context string of a COSE_Sign1 Sig_structure (RFC 9052
// §4.4).
const sigContext = "Signature1"

// VerifyDigest checks a 64-byte r||s signature over the SHA-256 digest of a
// Sig_structure, so a signer can check its signature against its key without
// encoding and parsing the message again.
func VerifyDigest(key *ecdsa.PublicKey, digest, sig []byte) error {
	return verifyECDSA(key, digest, sig)
}

// verifyECDSA verifies a 64-byte r||s ECDSA signature over a SHA-256 digest.
// The key's curve is not matched against alg here: callers take both from the
// verification method through signerkey.JOSEAlg, the one owner of that rule.
func verifyECDSA(key *ecdsa.PublicKey, digest, sig []byte) error {
	if key == nil {
		return fmt.Errorf("public key is nil")
	}
	if !eckey.IsPoint(key) {
		return eckey.ErrNotPoint
	}
	if len(sig) != 64 {
		return fmt.Errorf("COSE signature must be 64 bytes (r||s), got %d", len(sig))
	}

	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])

	if !ecdsa.Verify(key, digest, r, s) {
		return fmt.Errorf("COSE_Sign1 signature verification failed")
	}
	return nil
}

// COSEAlgForJOSE maps a JOSE algorithm name to its COSE algorithm identifier.
func COSEAlgForJOSE(jose string) (int, error) {
	switch jose {
	case "ES256":
		return AlgES256, nil
	case "ES256K":
		return AlgES256K, nil
	}
	return 0, fmt.Errorf("unsupported JOSE algorithm for COSE: %s; this SDK signs COSE with ES256 and ES256K only", errtext.Clip(jose))
}

// JOSEAlgForCOSE maps a COSE algorithm identifier to its JOSE algorithm name.
func JOSEAlgForCOSE(cose int) (string, error) {
	switch cose {
	case AlgES256:
		return "ES256", nil
	case AlgES256K:
		return "ES256K", nil
	}
	return "", fmt.Errorf("unsupported COSE algorithm: %d; this SDK verifies ES256 (%d) and ES256K (%d) only", cose, AlgES256, AlgES256K)
}

// CBOR encoding/decoding modes. encMode writes definite lengths in their
// shortest form, as RFC 9052 §9 asks, and sorts map keys. decMode checks that
// an item is well formed and decodes a float; a label used twice in one map is
// refused by scanLabelMap, not by decMode.
var (
	encMode cbor.EncMode
	decMode cbor.DecMode
)

func init() {
	var err error
	encMode, err = cbor.EncOptions{
		Sort:          cbor.SortCanonical,
		IndefLength:   cbor.IndefLengthForbidden,
		TagsMd:        cbor.TagsAllowed,
		BigIntConvert: cbor.BigIntConvertNone,
	}.EncMode()
	if err != nil {
		panic(fmt.Sprintf("cose: init enc mode: %v", err))
	}

	decMode, err = cbor.DecOptions{
		TagsMd:    cbor.TagsAllowed,
		DupMapKey: cbor.DupMapKeyEnforcedAPF,
	}.DecMode()
	if err != nil {
		panic(fmt.Sprintf("cose: init dec mode: %v", err))
	}
}
