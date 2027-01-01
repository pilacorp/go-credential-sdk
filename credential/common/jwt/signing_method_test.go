package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

// ecdsa.Verify dereferences the curve and both coordinates, so a key missing
// any of them is refused with an error, not a panic.
func TestVerifyECDSA_KeyWithoutCurveOrPoint(t *testing.T) {
	keys := map[string]*ecdsa.PublicKey{
		"zero value": {},
		"curve only": {Curve: elliptic.P256()},
		"no Y":       {Curve: elliptic.P256(), X: elliptic.P256().Params().Gx},
		"no curve":   {X: elliptic.P256().Params().Gx, Y: elliptic.P256().Params().Gy},
	}
	sig := make([]byte, 64)
	sig[31], sig[63] = 1, 1
	for name, key := range keys {
		t.Run(name, func(t *testing.T) {
			if err := VerifyECDSA("a.b", sig, key); !errors.Is(err, verificationmethod.ErrKeyNotPoint) {
				t.Fatalf("VerifyECDSA err = %v, want ErrKeyNotPoint", err)
			}
			if err := ES256K.Verify("a.b", sig, key); !errors.Is(err, verificationmethod.ErrKeyNotPoint) {
				t.Fatalf("SigningMethodES256K.Verify err = %v, want ErrKeyNotPoint", err)
			}
		})
	}
}

// A secp256k1 key whose coordinate is outside [0, p) names another point and
// must not verify the real key's signatures. Its parameters in a bare
// CurveParams name another curve, on which ecdsa.Verify panics. Each is
// refused.
func TestVerifyECDSA_CoordinateOutOfRange(t *testing.T) {
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("a.b"))
	sig, err := ethcrypto.Sign(digest[:], priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyECDSA("a.b", sig[:64], &priv.PublicKey); err != nil {
		t.Fatalf("the real key: %v", err)
	}
	p := ethcrypto.S256().Params().P
	k1params := *ethcrypto.S256().Params()
	for name, pub := range map[string]*ecdsa.PublicKey{
		"negative X":                          {Curve: ethcrypto.S256(), X: new(big.Int).Neg(priv.X), Y: priv.Y},
		"X plus p":                            {Curve: ethcrypto.S256(), X: new(big.Int).Add(priv.X, p), Y: priv.Y},
		"negative X, decred curve":            {Curve: secp256k1.S256(), X: new(big.Int).Neg(priv.X), Y: priv.Y},
		"X plus p, decred curve":              {Curve: secp256k1.S256(), X: new(big.Int).Add(priv.X, p), Y: priv.Y},
		"secp256k1 parameters in CurveParams": {Curve: &k1params, X: priv.X, Y: priv.Y},
	} {
		if err := VerifyECDSA("a.b", sig[:64], pub); !errors.Is(err, verificationmethod.ErrKeyNotPoint) {
			t.Errorf("%s: err = %v, want ErrKeyNotPoint", name, err)
		}
	}
}
