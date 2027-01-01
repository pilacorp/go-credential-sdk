package didcore

import (
	"bytes"
	"strings"
	"testing"

	"github.com/mr-tron/base58"
)

// The public keys CID 1.0 §2.2.2 prints as Multikey: Ed25519, P-256, P-384,
// SM2 and BLS12-381.
var publicMultikeyVectors = map[string]string{
	"Ed25519":   "z6MkmM42vxfqZQsv4ehtTjFFxQ4sQKS2w6WR7emozFAn5cxu",
	"P-256":     "zDnaerx9CtbPJ1q36T5Ln5wYt3MQYeGRG5ehnPAmxcf5mDZpv",
	"P-384":     "z82LkvCwHNreneWpsgPEbV3gu1C6NFJEBg4srfJ5gdxEsMGRJUz2sG9FE42shbn2xkZJh54",
	"SM2":       "zEPJc1vCfbG2aoZn8f3U8ggYRL4ZFfF63ZA3qFSk81WJxnCQr",
	"BLS12-381": "zUC7EK3ZakmukHhuncwkbySmomv3FmrkmS36E4Ks5rsb6VQSRpoCrx6Hb8e2Nk6UvJFSdyw9NK1scFXJp21gNNYFjVWNgaqyGnkyhtagagCpQb5B7tagJu3HDbjQ8h5ypoHjwBb",
}

// multikeyOf writes a two-byte header and key as base58btc Multikey text.
func multikeyOf(header, key []byte) string {
	return "z" + base58.Encode(append(append([]byte{}, header...), key...))
}

func TestCheckPublicMultikey_AcceptsPublicKeys(t *testing.T) {
	k1 := newK1Key(t).PublicKey
	for name, s := range publicMultikeyVectors {
		if err := CheckPublicMultikey(s); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := CheckPublicMultikey(multikeyOf(secp256k1PubMulticodec, k1Compressed(&k1))); err != nil {
		t.Errorf("secp256k1: %v", err)
	}
}

func TestCheckPublicMultikey_RefusesNonPublicKeys(t *testing.T) {
	k1 := newK1Key(t).PublicKey
	offCurve := k1Compressed(&k1)
	offCurve[0] += 2 // 0x04 or 0x05: no secp256k1 point starts with it
	bls := []byte{0xeb, 0x01}
	sm2 := []byte{0x86, 0x24}

	for name, s := range map[string]string{
		"not z":            "u" + strings.Repeat("A", 10),
		"not base58":       "z0",
		"empty key":        "z",
		"Ed25519 private":  multikeyOf([]byte{0x80, 0x26}, bytes.Repeat([]byte{1}, 64)),
		"P-256 short":      multikeyOf(p256PubMulticodec, k1Compressed(&k1)[:32]),
		"secp256k1 off":    multikeyOf(secp256k1PubMulticodec, offCurve),
		"SM2 uncompressed": multikeyOf(sm2, uncompressedSM2()),
		"BLS bottom bit 0": multikeyOf(bls, make([]byte, 96)),
		"longer than 135":  "z" + strings.Repeat("0", maxPublicMultikeyLen),
	} {
		if err := CheckPublicMultikey(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// uncompressedSM2 is an uncompressed-looking SM2 key: first byte 0x04.
func uncompressedSM2() []byte {
	b := make([]byte, 33)
	b[0] = 4
	return b
}

func TestMultikeyPoint_ReadsTheTwoECDSAKeysOnceAKey(t *testing.T) {
	k1 := newK1Key(t).PublicKey
	compressed := k1Compressed(&k1)
	uncompressed := k1Uncompressed(&k1)

	curve, point, ok := MultikeyPoint(multikeyOf(secp256k1PubMulticodec, compressed))
	if !ok || curve != "secp256k1" || !bytes.Equal(point, compressed) {
		t.Fatalf("secp256k1 compressed: curve=%q point=%x ok=%v", curve, point, ok)
	}
	_, other, ok := MultikeyPoint(multikeyOf(secp256k1PubMulticodec, uncompressed))
	if !ok || !bytes.Equal(other, compressed) {
		t.Fatalf("secp256k1 uncompressed: point=%x ok=%v, want the compressed point %x", other, ok, compressed)
	}

	if curve, point, ok := MultikeyPoint(publicMultikeyVectors["P-256"]); !ok || curve != "P-256" || len(point) != 33 {
		t.Errorf("P-256: curve=%q len(point)=%d ok=%v", curve, len(point), ok)
	}

	if _, _, ok := MultikeyPoint(publicMultikeyVectors["Ed25519"]); ok {
		t.Error("Ed25519: read as an ECDSA point")
	}
	if _, _, ok := MultikeyPoint("z" + strings.Repeat("0", maxMultikeyPointLen)); ok {
		t.Error("text longer than any point: read")
	}
}
