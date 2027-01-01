package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

func TestVerifyKeyPair(t *testing.T) {
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// decred's Curve value is not go-ethereum's; the same key must still match.
	decPub, err := secp256k1.ParsePubKey(ethcrypto.CompressPubkey(&priv.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		priv *ecdsa.PrivateKey
		pub  *ecdsa.PublicKey
		want bool
	}{
		"same key":                {priv, &priv.PublicKey, true},
		"same key from decred":    {priv, decPub.ToECDSA(), true},
		"other key":               {priv, &other.PublicKey, false},
		"P-256 key with no point": {p256, &ecdsa.PublicKey{Curve: elliptic.P256()}, false},
		// The secp256k1 point read as P-256 is off that curve.
		"P-256 label on a secp256k1 key": {priv, &ecdsa.PublicKey{Curve: elliptic.P256(), X: priv.X, Y: priv.Y}, false}, //nolint:staticcheck // the test builds a mislabelled key
	} {
		t.Run(name, func(t *testing.T) {
			if got := VerifyKeyPair(tc.priv, tc.pub); got != tc.want {
				t.Errorf("VerifyKeyPair = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestVerifyKeyPair_NilKeys(t *testing.T) {
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if VerifyKeyPair(nil, &priv.PublicKey) {
		t.Fatal("nil private key matched")
	}
	if VerifyKeyPair(priv, nil) {
		t.Fatal("nil public key matched")
	}
}

// A key with no curve or no point verifies nothing; it does not panic.
func TestVerify_PartialPublicKey(t *testing.T) {
	digest := make([]byte, 32)
	sig := make([]byte, 64)
	sig[31], sig[63] = 1, 1
	for name, pub := range map[string]*ecdsa.PublicKey{
		"no curve": {},
		"no point": {Curve: elliptic.P256()},
	} {
		t.Run(name, func(t *testing.T) {
			if VerifyP256(pub, digest, sig) {
				t.Fatal("VerifyP256 accepted")
			}
			if VerifyECDSA(pub, digest, sig) {
				t.Fatal("VerifyECDSA accepted")
			}
			if ok, err := ECDSAVerifySignature(pub, hex.EncodeToString(sig), digest); ok || !errors.Is(err, verificationmethod.ErrKeyNotPoint) {
				t.Fatalf("ECDSAVerifySignature = %v, %v; want ErrKeyNotPoint", ok, err)
			}
		})
	}
}

// A secp256k1 key whose coordinate is outside [0, p) names another point:
// the verifiers reduce it and would accept the real key's signatures. Its
// parameters in a bare CurveParams name another curve, on which
// ecdsa.Verify panics. Each is refused.
func TestVerifyECDSA_CoordinateOutOfRange(t *testing.T) {
	priv, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("m"))
	digest := sum[:]
	sig, err := ethcrypto.Sign(digest, priv)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyECDSA(&priv.PublicKey, digest, sig[:64]) {
		t.Fatal("the real key does not verify its own signature")
	}
	if !VerifyECDSA(&priv.PublicKey, digest, sig) {
		t.Fatal("the 65-byte form, with its recovery byte, does not verify")
	}
	p := ethcrypto.S256().Params().P
	k1params := *ethcrypto.S256().Params()
	for name, pub := range map[string]*ecdsa.PublicKey{
		"negative X":                          {Curve: ethcrypto.S256(), X: new(big.Int).Neg(priv.X), Y: priv.Y},
		"X plus p":                            {Curve: ethcrypto.S256(), X: new(big.Int).Add(priv.X, p), Y: priv.Y},
		"negative X, decred curve":            {Curve: secp256k1.S256(), X: new(big.Int).Neg(priv.X), Y: priv.Y},
		"negative Y":                          {Curve: ethcrypto.S256(), X: priv.X, Y: new(big.Int).Neg(priv.Y)},
		"negative Y, decred curve":            {Curve: secp256k1.S256(), X: priv.X, Y: new(big.Int).Neg(priv.Y)},
		"X plus p, decred curve":              {Curve: secp256k1.S256(), X: new(big.Int).Add(priv.X, p), Y: priv.Y},
		"secp256k1 parameters in CurveParams": {Curve: &k1params, X: priv.X, Y: priv.Y},
	} {
		if VerifyECDSA(pub, digest, sig[:64]) {
			t.Errorf("%s: verified the real key's signature", name)
		}
	}
}

// crypto/ecdsa verifies with any Curve value of P-256, so a key whose curve is
// elliptic.P256().Params() verifies as it does with elliptic.P256().
func TestVerifyP256_CurveParams(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("m"))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	pub := &ecdsa.PublicKey{Curve: elliptic.P256().Params(), X: priv.X, Y: priv.Y}
	if !VerifyP256(pub, digest[:], sig) || !VerifyECDSA(pub, digest[:], sig) {
		t.Fatal("a P-256 key on elliptic.P256().Params() does not verify its own signature")
	}
}

// A bare CurveParams outside the NIST sets computes on a curve whose generator
// need not be on it, and ecdsa.Verify panics there; a key on such a curve is
// refused, not verified.
func TestVerify_BareCurveParamsRefused(t *testing.T) {
	k1 := *ethcrypto.S256().Params()
	b5 := *elliptic.P256().Params()
	b5.B = big.NewInt(5)
	digest := sha256.Sum256([]byte("m"))
	sig := make([]byte, 64)
	sig[31], sig[63] = 1, 1
	for name, params := range map[string]*elliptic.CurveParams{"secp256k1 parameters": &k1, "P-256 with b=5": &b5} {
		x, y := pointOnBareParams(params)
		pub := &ecdsa.PublicKey{Curve: params, X: x, Y: y}
		if VerifyECDSA(pub, digest[:], sig) || VerifyP256(pub, digest[:], sig) {
			t.Errorf("%s: verified", name)
		}
		if ok, err := ECDSAVerifySignature(pub, hex.EncodeToString(sig), digest[:]); ok || err == nil {
			t.Errorf("%s: ECDSAVerifySignature = %v, %v", name, ok, err)
		}
	}
}

// pointOnBareParams returns a point on y² = x³ - 3x + b over params' field,
// the curve a bare CurveParams computes with, whatever curve params name.
func pointOnBareParams(params *elliptic.CurveParams) (x, y *big.Int) {
	for x = big.NewInt(1); ; x.Add(x, big.NewInt(1)) {
		rhs := new(big.Int).Exp(x, big.NewInt(3), params.P)
		rhs.Sub(rhs, new(big.Int).Mul(big.NewInt(3), x))
		rhs.Add(rhs, params.B)
		rhs.Mod(rhs, params.P)
		if y = new(big.Int).ModSqrt(rhs, params.P); y != nil {
			return x, y
		}
	}
}
