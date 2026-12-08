package crypto

import (
	"encoding/hex"
	"testing"

	gcrypto "github.com/ethereum/go-ethereum/crypto"
)

// A legacy hex proof is r||s (64 bytes) or r||s||v (65 bytes). v plays no part
// in verifying against a known key, so only the recovery ids a signer can emit
// are accepted; any other last byte would give one signature many spellings.
func TestECDSAVerifySignature_RecoveryByte(t *testing.T) {
	key, err := gcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := gcrypto.Keccak256([]byte("legacy hex proof"))
	sig, err := gcrypto.Sign(msg, key) // r||s||v, v in {0,1}
	if err != nil {
		t.Fatal(err)
	}

	withV := func(v byte) string {
		s := append([]byte{}, sig...)
		s[64] = v
		return hex.EncodeToString(s)
	}

	for _, v := range []byte{0, 1, 27, 28} {
		ok, err := ECDSAVerifySignature(&key.PublicKey, withV(v), msg)
		if err != nil || !ok {
			t.Errorf("v=%d: expected valid, got ok=%v err=%v", v, ok, err)
		}
	}
	if ok, err := ECDSAVerifySignature(&key.PublicKey, hex.EncodeToString(sig[:64]), msg); err != nil || !ok {
		t.Errorf("64-byte r||s: expected valid, got ok=%v err=%v", ok, err)
	}

	for _, v := range []byte{2, 26, 29, 0x5a, 0xff} {
		ok, err := ECDSAVerifySignature(&key.PublicKey, withV(v), msg)
		if ok || err == nil {
			t.Errorf("v=%d: expected an error, got ok=%v err=%v", v, ok, err)
		}
	}
}
