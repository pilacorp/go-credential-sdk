package didcore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"
)

func TestJSONProbe(t *testing.T) {
	// deterministic P-256 key
	d := new(big.Int).SetBytes([]byte{
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
		17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32})
	x, y := elliptic.P256().ScalarBaseMult(d.Bytes())
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}

	vmE, err := NewP256VM("did:example:1", "key-1", pub)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := NewP256MultikeyVM("did:example:1", "key-2", pub)
	if err != nil {
		t.Fatal(err)
	}
	doc := NewDIDDocument("did:example:1", vmE, mk)
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("JSONDOC\t%s\n", b)
	mb, _ := EncodePubMultibase(pub)
	fmt.Printf("MULTIBASE\t%s\n", mb)
	raw, _ := PubToMultikeyBytes(pub)
	fmt.Printf("MULTIKEYBYTES\t%x\n", raw)
}
