package didcore

import (
	"encoding/hex"
	"fmt"
	"testing"
)

func TestErrTextProbe(t *testing.T) {
	cases := map[string]string{
		"compressed bad prefix byte": "02" + hex.EncodeToString(make([]byte, 32)),
		"compressed not on curve":    "02" + "ff" + hex.EncodeToString(make([]byte, 31)),
		"uncompressed zeros":         "04" + hex.EncodeToString(make([]byte, 64)),
		"uncompressed not on curve":  "04" + "01" + hex.EncodeToString(make([]byte, 63)),
		"too short":                  "0401",
		"bad hex":                    "zz",
		"empty":                      "",
	}
	for name, h := range cases {
		_, err := Secp256k1PubFromHex(h)
		fmt.Printf("SECP_HEX\t%s\t%v\n", name, err)
	}
	for name, j := range map[string]*JWK{
		"secp256k1 zero x/y": {Kty: "EC", Crv: "secp256k1", X: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Y: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
	} {
		_, err := ECPubFromJWK(j)
		fmt.Printf("JWK\t%s\t%v\n", name, err)
	}
}
