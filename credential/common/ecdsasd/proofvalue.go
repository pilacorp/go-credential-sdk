package ecdsasd

import (
	"bytes"
	"crypto/elliptic"
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/fxamacker/cbor/v2"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// Spec-conformant ecdsa-sd-2023 proof value serialization (W3C vc-di-ecdsa).
// Base proof header 0xd95d00, derived proof header 0xd95d01, CBOR payload,
// then multibase base64url-no-pad with a leading 'u'.
var (
	baseProofHeader    = []byte{0xd9, 0x5d, 0x00}
	derivedProofHeader = []byte{0xd9, 0x5d, 0x01}
)

// cborDet encodes with RFC 8949 core-deterministic rules (sorted map keys,
// shortest-form integers, definite lengths) so the proofValue is byte-exact and
// matches the reference cborg encoder.
var cborDet = func() cbor.EncMode {
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return em
}()

type specBaseProof struct {
	BaseSignature     []byte
	PublicKey         []byte // 35-byte Multikey-encoded ephemeral public key
	HMACKey           []byte
	Signatures        [][]byte
	MandatoryPointers []string
}

type specDerivedProof struct {
	BaseSignature    []byte
	PublicKey        []byte
	Signatures       [][]byte
	LabelMap         map[string]string // "c14nN" -> "u<base64url>"
	MandatoryIndexes []int
}

func serializeBaseProofValue(p *specBaseProof) (string, error) {
	// Encode mandatoryPointers as an empty CBOR array (not null) when none were
	// given, so the proof value always carries the array component per spec.
	mandatoryPointers := p.MandatoryPointers
	if mandatoryPointers == nil {
		mandatoryPointers = []string{}
	}
	payload := []interface{}{p.BaseSignature, p.PublicKey, p.HMACKey, p.Signatures, mandatoryPointers}
	enc, err := cborDet.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("ecdsasd: cbor marshal base proof: %w", err)
	}
	return multibaseProofValue(baseProofHeader, enc), nil
}

func parseBaseProofValue(proofValue string) (*specBaseProof, error) {
	raw, err := decodeProofValue(proofValue, baseProofHeader)
	if err != nil {
		return nil, err
	}
	var arr []cbor.RawMessage
	if err := cbor.Unmarshal(raw, &arr); err != nil {
		return nil, fmt.Errorf("ecdsasd: cbor unmarshal base proof: %w", err)
	}
	if len(arr) != 5 {
		return nil, fmt.Errorf("ecdsasd: base proof value: want 5 elements, got %d", len(arr))
	}
	out := &specBaseProof{}
	if err := cbor.Unmarshal(arr[0], &out.BaseSignature); err != nil {
		return nil, err
	}
	if err := cbor.Unmarshal(arr[1], &out.PublicKey); err != nil {
		return nil, err
	}
	if err := cbor.Unmarshal(arr[2], &out.HMACKey); err != nil {
		return nil, err
	}
	if err := cbor.Unmarshal(arr[3], &out.Signatures); err != nil {
		return nil, err
	}
	if err := cbor.Unmarshal(arr[4], &out.MandatoryPointers); err != nil {
		return nil, err
	}
	return out, nil
}

func serializeDisclosureProofValue(p *specDerivedProof) (string, error) {
	compressed, err := compressLabelMap(p.LabelMap)
	if err != nil {
		return "", err
	}
	mIdx := make([]uint64, len(p.MandatoryIndexes))
	for i, n := range p.MandatoryIndexes {
		mIdx[i] = uint64(n)
	}
	payload := []interface{}{p.BaseSignature, p.PublicKey, p.Signatures, compressed, mIdx}
	enc, err := cborDet.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("ecdsasd: cbor marshal derived proof: %w", err)
	}
	return multibaseProofValue(derivedProofHeader, enc), nil
}

func parseDisclosureProofValue(proofValue string) (*specDerivedProof, error) {
	raw, err := decodeProofValue(proofValue, derivedProofHeader)
	if err != nil {
		return nil, err
	}
	var arr []cbor.RawMessage
	if err := cbor.Unmarshal(raw, &arr); err != nil {
		return nil, fmt.Errorf("ecdsasd: cbor unmarshal derived proof: %w", err)
	}
	if len(arr) != 5 {
		return nil, fmt.Errorf("ecdsasd: derived proof value: want 5 elements, got %d", len(arr))
	}
	out := &specDerivedProof{}
	if err := cbor.Unmarshal(arr[0], &out.BaseSignature); err != nil {
		return nil, err
	}
	if err := cbor.Unmarshal(arr[1], &out.PublicKey); err != nil {
		return nil, err
	}
	if err := cbor.Unmarshal(arr[2], &out.Signatures); err != nil {
		return nil, err
	}
	var compressed map[uint64][]byte
	if err := cbor.Unmarshal(arr[3], &compressed); err != nil {
		return nil, err
	}
	out.LabelMap = decompressLabelMap(compressed)
	var mIdx []uint64
	if err := cbor.Unmarshal(arr[4], &mIdx); err != nil {
		return nil, err
	}
	out.MandatoryIndexes = make([]int, len(mIdx))
	for i, n := range mIdx {
		out.MandatoryIndexes[i] = int(n)
	}
	return out, nil
}

func compressLabelMap(labelMap map[string]string) (map[uint64][]byte, error) {
	out := make(map[uint64][]byte, len(labelMap))
	// Sorted, so a malformed label map names the same entry on every run.
	keys := make([]string, 0, len(labelMap))
	for k := range labelMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := labelMap[k]
		num, err := strconv.ParseUint(strings.TrimPrefix(k, "c14n"), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("ecdsasd: label map key %.64q: %w", k, err)
		}
		if !strings.HasPrefix(v, "u") {
			return nil, fmt.Errorf("ecdsasd: label map value %.64q is not base64url-no-pad multibase ('u')", v)
		}
		b, err := jose.DecodeSegment(v[1:])
		if err != nil {
			return nil, fmt.Errorf("ecdsasd: label map value %.64q: %w", v, err)
		}
		out[num] = b
	}
	return out, nil
}

func decompressLabelMap(compressed map[uint64][]byte) map[string]string {
	out := make(map[string]string, len(compressed))
	keys := make([]uint64, 0, len(compressed))
	for k := range compressed {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	for _, k := range keys {
		out[fmt.Sprintf("c14n%d", k)] = "u" + base64.RawURLEncoding.EncodeToString(compressed[k])
	}
	return out
}

func multibaseProofValue(header, payload []byte) string {
	buf := append(append([]byte{}, header...), payload...)
	return "u" + base64.RawURLEncoding.EncodeToString(buf)
}

func decodeProofValue(proofValue string, header []byte) ([]byte, error) {
	if len(proofValue) == 0 || proofValue[0] != 'u' {
		return nil, fmt.Errorf("ecdsasd: proof value must be base64url-no-pad multibase ('u')")
	}
	// One spelling per proof value, as for JWS segments: no CR/LF, no set pad
	// bits (RFC 4648 §3.5), which the stdlib decoder lets through.
	raw, err := jose.DecodeSegment(proofValue[1:])
	if err != nil {
		return nil, fmt.Errorf("ecdsasd: decode proof value: %w", err)
	}
	if !bytes.HasPrefix(raw, header) {
		return nil, fmt.Errorf("ecdsasd: proof value has wrong header")
	}
	return raw[len(header):], nil
}

// LowSProofValue returns proofValue, a base or derived ecdsa-sd-2023 proof
// value, with its ECDSA signatures folded to low-S (signer.LowSSignature), so
// a proof attached from outside the SDK has one form and one Hash(). The
// per-statement signatures are made with a P-256 ephemeral key, so they are
// always folded on P-256. The base signature is folded only when baseCurve, the
// curve of the issuer's key, is given: a 64-byte base signature may be P-256 or
// secp256k1, and folding with the wrong order breaks it. A value it cannot read,
// or that is already low-S, is returned as given.
func LowSProofValue(proofValue string, baseCurve elliptic.Curve) string {
	foldAll := func(base []byte, sigs [][]byte) ([]byte, bool) {
		changed := false
		if baseCurve != nil {
			if low := signer.LowSSignature(baseCurve, base); !bytes.Equal(low, base) {
				base, changed = low, true
			}
		}
		for i, sig := range sigs {
			if low := signer.LowSSignature(elliptic.P256(), sig); !bytes.Equal(low, sig) {
				sigs[i], changed = low, true
			}
		}
		return base, changed
	}
	if bp, err := parseBaseProofValue(proofValue); err == nil {
		var changed bool
		if bp.BaseSignature, changed = foldAll(bp.BaseSignature, bp.Signatures); !changed {
			return proofValue
		}
		if out, err := serializeBaseProofValue(bp); err == nil {
			return out
		}
		return proofValue
	}
	if dp, err := parseDisclosureProofValue(proofValue); err == nil {
		var changed bool
		if dp.BaseSignature, changed = foldAll(dp.BaseSignature, dp.Signatures); !changed {
			return proofValue
		}
		if out, err := serializeDisclosureProofValue(dp); err == nil {
			return out
		}
	}
	return proofValue
}
