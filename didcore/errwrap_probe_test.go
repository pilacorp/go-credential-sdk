package didcore

import (
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
)

func TestErrWrapProbe(t *testing.T) {
	for name, h := range map[string]string{
		"uncompressed zeros":      "04" + hex.EncodeToString(make([]byte, 64)),
		"compressed not on curve": "02" + "ff" + hex.EncodeToString(make([]byte, 31)),
	} {
		_, err := Secp256k1PubFromHex(h)
		fmt.Printf("WRAP\t%s\tErrKeyNotPoint=%v\n", name, errors.Is(err, ErrKeyNotPoint))
	}
	j := &JWK{Kty: "EC", Crv: "secp256k1", X: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Y: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	_, err := ECPubFromJWK(j)
	fmt.Printf("WRAP\tjwk zero\tErrKeyNotPoint=%v\n", errors.Is(err, ErrKeyNotPoint))
}
