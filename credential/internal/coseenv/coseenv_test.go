package coseenv

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
)

type signFunc func(digest []byte) ([]byte, error)

func (f signFunc) Sign(digest []byte) ([]byte, error) { return f(digest) }

var testProfile = Profile{Kind: "credential", MediaType: "vc+cose", ContentType: "application/vc", Purpose: signerkey.AssertionMethod}

// rs signs digest with k as 64-byte r||s, with s forced high when high is
// set, the form a signer that does not normalize may return.
func rs(t *testing.T, k *ecdsa.PrivateKey, digest []byte, high bool) []byte {
	t.Helper()
	r, s, err := ecdsa.Sign(rand.Reader, k, digest)
	if err != nil {
		t.Fatal(err)
	}
	n := k.Curve.Params().N
	if high == (s.Cmp(new(big.Int).Rsh(n, 1)) <= 0) {
		s = new(big.Int).Sub(n, s)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

// Seal accepts a signature by the rules every JOSE signing path applies
// (signerkey.Accept): a trailing recovery id is trimmed, s is folded low, and
// a signature that does not verify against the bound key, a signature of
// another size, or a key that is not bound is refused before the message is
// handed out.
func TestSealAcceptsAsTheJOSEPaths(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	secp, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p256Key := jwt.SigningKey{ID: "did:example:x#key-1", Alg: "ES256", PublicKey: &p256.PublicKey}
	secpKey := jwt.SigningKey{ID: "did:example:x#key-1", Alg: "ES256K", PublicKey: &secp.PublicKey}
	payload := []byte(`{"issuer":"did:example:x"}`)

	cases := []struct {
		name    string
		key     jwt.SigningKey
		sign    signFunc
		wantErr string
	}{
		{"right key, high-S", p256Key, func(d []byte) ([]byte, error) { return rs(t, p256, d, true), nil }, ""},
		{"secp256k1 r||s||v", secpKey, func(d []byte) ([]byte, error) { return crypto.Sign(d, secp) }, ""},
		{"another key", p256Key, func(d []byte) ([]byte, error) { return rs(t, other, d, false), nil }, "does not verify against verification method"},
		{"72 bytes (DER)", p256Key, func([]byte) ([]byte, error) { return make([]byte, 72), nil }, "got 72 bytes: the signer returned another format, not a COSE signature"},
		{"no key bound", jwt.SigningKey{ID: "did:example:x#key-1", Alg: "ES256"}, func(d []byte) ([]byte, error) { return rs(t, p256, d, false), nil }, "no verification method is bound"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var returned []byte
			sign := func(d []byte) ([]byte, error) {
				sig, err := tc.sign(d)
				returned = sig
				return sig, err
			}
			msg, err := testProfile.Seal(payload, tc.key, signFunc(sign))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			_, _, sig, err := cose.Parse1(msg.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			n := tc.key.PublicKey.Curve.Params().N
			if len(sig) != 64 || !bytes.Equal(sig[:32], returned[:32]) ||
				new(big.Int).SetBytes(sig[32:]).Cmp(new(big.Int).Rsh(n, 1)) > 0 {
				t.Fatalf("signature carried = %x, want r||s of the signer's r with s folded low", sig)
			}
		})
	}
}
