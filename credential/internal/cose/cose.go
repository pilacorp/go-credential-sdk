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
	"math/big"

	"github.com/fxamacker/cbor/v2"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// COSE header labels (RFC 9052 §3.1, IANA COSE Header Parameters).
const (
	HeaderAlg         = 1
	HeaderCrit        = 2 // Critical headers (RFC 9052 §3.1)
	HeaderContentType = 3
	HeaderKid         = 4
	HeaderTyp         = 16 // CoAP Content-Format / "typ" per RFC 9596
)

// COSE algorithm identifiers (IANA COSE Algorithms).
const (
	AlgES256  = -7  // ECDSA w/ SHA-256, P-256
	AlgES256K = -47 // ECDSA w/ SHA-256, secp256k1 (RFC 8812)
)

// Protected carries the COSE protected header fields the credential layer
// uses. It maps 1:1 to the CBOR map inside the protected-header bstr.
type Protected struct {
	Alg         int    // Label 1: algorithm identifier
	ContentType string // Label 3: e.g. "application/vc"
	Kid         string // Label 4: verification method DID URL
	Typ         string // Label 16: e.g. "application/vc+cose"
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
	if p.Typ != "" {
		m[HeaderTyp] = p.Typ
	}
	return encMode.Marshal(m)
}

// decode parses a CBOR-encoded protected header map.
func decodeProtected(data []byte) (Protected, error) {
	// RFC 9052 §3: a label is an int or a tstr. Only the int labels below are
	// read; any other label is ignored, as VC-JOSE-COSE §3.3.3 requires.
	// Positive CBOR ints decode to uint64 as interface map keys.
	var raw map[interface{}]cbor.RawMessage
	if err := decMode.Unmarshal(data, &raw); err != nil {
		return Protected{}, decodeError("decode protected header", err)
	}

	var p Protected

	if v, ok := raw[uint64(HeaderAlg)]; ok {
		var alg int
		if err := decMode.Unmarshal(v, &alg); err != nil {
			return Protected{}, fmt.Errorf("decode alg: %w", err)
		}
		p.Alg = alg
	}

	if v, ok := raw[uint64(HeaderContentType)]; ok {
		var ct string
		if err := decMode.Unmarshal(v, &ct); err != nil {
			return Protected{}, fmt.Errorf("decode content_type: %w", err)
		}
		p.ContentType = ct
	}

	if v, ok := raw[uint64(HeaderKid)]; ok {
		// kid may be encoded as bstr or tstr; accept both.
		var kidBytes []byte
		if err := decMode.Unmarshal(v, &kidBytes); err != nil {
			// Try text string.
			var kidStr string
			if err2 := decMode.Unmarshal(v, &kidStr); err2 != nil {
				return Protected{}, fmt.Errorf("decode kid: %w", err)
			}
			p.Kid = kidStr
		} else {
			p.Kid = string(kidBytes)
		}
	}

	if v, ok := raw[uint64(HeaderTyp)]; ok {
		var typ string
		if err := decMode.Unmarshal(v, &typ); err != nil {
			return Protected{}, fmt.Errorf("decode typ: %w", err)
		}
		p.Typ = typ
	}

	// RFC 9052 §3.1: if crit (label 2) is present, every listed label must
	// be present in the protected bucket AND processed by this implementation.
	// An empty or malformed crit is a fatal error.
	if v, ok := raw[uint64(HeaderCrit)]; ok {
		if err := validateCrit(v, raw); err != nil {
			return Protected{}, err
		}
	}

	return p, nil
}

// processedLabels is the set of protected-header labels this implementation
// processes. Used by validateCrit to enforce RFC 9052 §3.1.
var processedLabels = map[int]bool{
	HeaderAlg:         true,
	HeaderCrit:        true,
	HeaderContentType: true,
	HeaderKid:         true,
	HeaderTyp:         true,
}

// validateCrit enforces RFC 9052 §3.1 for the crit parameter: the value must
// be a non-empty array of labels; every listed label must be present in the
// protected bucket and processed by this implementation. A tstr or negative
// label is never processed here, so listing one is refused.
func validateCrit(critRaw cbor.RawMessage, protMap map[interface{}]cbor.RawMessage) error {
	var labels []interface{}
	if err := decMode.Unmarshal(critRaw, &labels); err != nil {
		return decodeError("crit (label 2): must be an array of labels", err)
	}
	if len(labels) == 0 {
		return fmt.Errorf("crit (label 2): empty array is not valid (RFC 9052 §3.1)")
	}
	for _, label := range labels {
		n, isUint := label.(uint64)
		if !isUint || n > HeaderTyp || !processedLabels[int(n)] {
			return fmt.Errorf("crit (label 2): label %q is not processed by this implementation", errtext.Clip(fmt.Sprint(label)))
		}
		if _, present := protMap[n]; !present {
			return fmt.Errorf("crit (label 2): label %d is listed but not present in the protected header", n)
		}
	}
	return nil
}

// SignFunc signs a SHA-256 digest and returns the signature as 64-byte r||s.
// The credential layer passes signerkey.Accept's result, which trims a
// recovery id and folds s low.
type SignFunc func(digest []byte) ([]byte, error)

// COSE_Sign1 is the CBOR structure: Tag(18, [protected, unprotected, payload, signature]).
// cborSign1 is the untagged array inside the tag.
type cborSign1 struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected map[interface{}]cbor.RawMessage // unsigned; values kept as bytes, never read
	Payload     []byte
	Signature   []byte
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

	sigStructure, err := buildSigStructure(protBytes, payload)
	if err != nil {
		return nil, fmt.Errorf("build Sig_structure: %w", err)
	}

	digest := sha256.Sum256(sigStructure)

	sig, err := sign(digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if len(sig) != 64 {
		return nil, fmt.Errorf("signature must be 64 bytes (r||s), got %d", len(sig))
	}

	msg := cbor.Tag{
		Number:  18,
		Content: cborSign1{Protected: protBytes, Unprotected: map[interface{}]cbor.RawMessage{}, Payload: payload, Signature: sig},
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

// Verify1 parses and verifies a COSE_Sign1 message, returning the protected
// header and payload on success. The message is decoded once.
func Verify1(data []byte, key *ecdsa.PublicKey, allowedAlgs []int) (Protected, []byte, error) {
	raw, err := parseRaw(data)
	if err != nil {
		return Protected{}, nil, err
	}
	prot, err := decodeProtected(raw.Protected)
	if err != nil {
		return Protected{}, nil, err
	}

	// Check the algorithm is one the caller allows.
	allowed := false
	for _, a := range allowedAlgs {
		if prot.Alg == a {
			allowed = true
			break
		}
	}
	if !allowed {
		return Protected{}, nil, fmt.Errorf("COSE alg %d is not in the allowed set %v", prot.Alg, allowedAlgs)
	}

	sigStructure, err := buildSigStructure(raw.Protected, raw.Payload)
	if err != nil {
		return Protected{}, nil, fmt.Errorf("build Sig_structure: %w", err)
	}

	digest := sha256.Sum256(sigStructure)

	if err := verifyECDSA(key, digest[:], raw.Signature); err != nil {
		return Protected{}, nil, err
	}

	return prot, raw.Payload, nil
}

// Parse1 parses a COSE_Sign1 message without verifying the signature.
// Returns the protected header, payload, and raw signature.
func Parse1(data []byte) (Protected, []byte, []byte, error) {
	raw, err := parseRaw(data)
	if err != nil {
		return Protected{}, nil, nil, err
	}

	prot, err := decodeProtected(raw.Protected)
	if err != nil {
		return Protected{}, nil, nil, err
	}

	return prot, raw.Payload, raw.Signature, nil
}

// parseRaw extracts the raw COSE_Sign1 fields from CBOR bytes.
func parseRaw(data []byte) (cborSign1, error) {
	if len(data) == 0 {
		return cborSign1{}, fmt.Errorf("empty COSE_Sign1 input")
	}
	// RawTag keeps the content as bytes: cbor.Tag would build the whole
	// message, the unsigned unprotected header included, as an interface
	// tree, then re-encode it to decode the array.
	var tagged cbor.RawTag
	if err := decMode.Unmarshal(data, &tagged); err != nil {
		return cborSign1{}, decodeError("decode COSE_Sign1 tag", err)
	}
	if tagged.Number != 18 {
		return cborSign1{}, fmt.Errorf("expected CBOR tag 18 (COSE_Sign1), got %d", tagged.Number)
	}
	var raw cborSign1
	if err := decMode.Unmarshal(tagged.Content, &raw); err != nil {
		return cborSign1{}, decodeError("decode COSE_Sign1 array", err)
	}
	return raw, nil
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

// IsCOSESign1 reports whether data looks like a COSE_Sign1 message: it starts
// with CBOR tag 18 (0xd2) followed by a 4-element array.
func IsCOSESign1(data []byte) bool {
	if len(data) < 2 {
		return false
	}
	// CBOR tag 18: single-byte tag encoding is 0xc0 + 18 = 0xd2.
	// A 4-element array: 0x84.
	return data[0] == 0xd2 && data[1] == 0x84
}

// buildSigStructure builds the Sig_structure1 per RFC 9052 §4.4:
// Sig_structure1 = ["Signature1", protectedBytes, externalAAD, payload]
// externalAAD is empty (no external additional authenticated data).
func buildSigStructure(protectedBytes, payload []byte) ([]byte, error) {
	sigStructure := []interface{}{
		"Signature1",
		protectedBytes,
		[]byte{}, // external_aad
		payload,
	}
	return encMode.Marshal(sigStructure)
}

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
	return 0, fmt.Errorf("unsupported JOSE algorithm for COSE: %s", jose)
}

// JOSEAlgForCOSE maps a COSE algorithm identifier to its JOSE algorithm name.
func JOSEAlgForCOSE(cose int) (string, error) {
	switch cose {
	case AlgES256:
		return "ES256", nil
	case AlgES256K:
		return "ES256K", nil
	}
	return "", fmt.Errorf("unsupported COSE algorithm: %d", cose)
}

// CBOR encoding/decoding modes. Deterministic encoding for the protected
// header and Sig_structure ensures Hash() is stable across serialisations.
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
