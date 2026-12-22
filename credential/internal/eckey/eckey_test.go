package eckey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/hex"
	"math/big"
	"testing"

	btcec "github.com/btcsuite/btcd/btcec/v2"
	"github.com/ethereum/go-ethereum/crypto"
)

// The generator of each curve, as SEC 1 uncompressed bytes (SEC 2 §2.4.1,
// FIPS 186-5 / SP 800-186 §3.2.1.3), is the private key 1's public key.
const (
	secp256k1G = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
		"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
	p256G = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
		"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)

func one() []byte {
	b := make([]byte, 32)
	b[31] = 1
	return b
}

func TestUncompressedBytes(t *testing.T) {
	p256, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), one())
	if err != nil {
		t.Fatal(err)
	}
	geth, err := crypto.ToECDSA(one())
	if err != nil {
		t.Fatal(err)
	}
	// btcec's Curve value is not go-ethereum's, and both must read the same.
	_, btcPub := btcec.PrivKeyFromBytes(one())
	btc := btcPub.ToECDSA()

	for name, tc := range map[string]struct {
		pub  *ecdsa.PublicKey
		want string
	}{
		"P-256":             {&p256.PublicKey, p256G},
		"secp256k1 (geth)":  {&geth.PublicKey, secp256k1G},
		"secp256k1 (btcec)": {btc, secp256k1G},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := UncompressedBytes(tc.pub)
			if err != nil {
				t.Fatalf("UncompressedBytes: %v", err)
			}
			if want, _ := hex.DecodeString(tc.want); !bytes.Equal(got, want) {
				t.Errorf("got %x, want %s", got, tc.want)
			}
		})
	}
}

// A P-256 point read as secp256k1 is not on that curve.
func TestUncompressedBytesRefusesPointOffCurve(t *testing.T) {
	p256, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), one())
	if err != nil {
		t.Fatal(err)
	}
	wrong := p256.PublicKey
	wrong.Curve = crypto.S256()
	if _, err := UncompressedBytes(&wrong); err == nil {
		t.Fatal("UncompressedBytes accepted a P-256 point labelled secp256k1")
	}
	if _, err := UncompressedBytes(nil); err == nil {
		t.Fatal("UncompressedBytes accepted a nil key")
	}
}

// A key built by hand without a coordinate is refused, not dereferenced.
func TestUncompressedBytesRefusesMissingCoordinate(t *testing.T) {
	for name, curve := range map[string]elliptic.Curve{"P-256": elliptic.P256(), "secp256k1": crypto.S256()} {
		t.Run(name, func(t *testing.T) {
			if _, err := UncompressedBytes(&ecdsa.PublicKey{Curve: curve}); err == nil {
				t.Fatal("UncompressedBytes accepted a key with no coordinates")
			}
		})
	}
}

// A secp256k1 coordinate outside [0, 2^256) names no point, even when its
// low 256 bits or its absolute value do.
func TestUncompressedBytesRefusesSecp256k1CoordinateOutOfRange(t *testing.T) {
	key, err := crypto.ToECDSA(one())
	if err != nil {
		t.Fatal(err)
	}
	for name, x := range map[string]*big.Int{
		"plus 2^256": new(big.Int).Add(key.X, new(big.Int).Lsh(big.NewInt(1), 256)), //nolint:staticcheck // the test builds a bad coordinate
		"negative":   new(big.Int).Neg(key.X),                                       //nolint:staticcheck // the test builds a bad coordinate
	} {
		t.Run(name, func(t *testing.T) {
			bad := &ecdsa.PublicKey{Curve: crypto.S256(), X: x, Y: key.Y} //nolint:staticcheck // the test builds a bad coordinate
			if _, err := UncompressedBytes(bad); err == nil {
				t.Fatal("UncompressedBytes accepted a coordinate out of range")
			}
		})
	}
}

// The P-256 order n (FIPS 186-5 / SP 800-186 §3.2.1.3).
const p256N = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"

func TestParseP256PrivateKey(t *testing.T) {
	n, _ := new(big.Int).SetString(p256N, 16)
	scalar := func(v *big.Int) []byte { return v.FillBytes(make([]byte, 32)) }
	const outOfRange = "a P-256 private key must be from 1 to n-1"
	for name, tc := range map[string]struct {
		d       []byte
		wantErr string // empty when the key is accepted
	}{
		"1":        {one(), ""},
		"n-1":      {scalar(new(big.Int).Sub(n, big.NewInt(1))), ""},
		"0":        {make([]byte, 32), outOfRange},
		"n":        {scalar(n), outOfRange},
		"31 bytes": {one()[1:], "a P-256 private key is 32 bytes, got 31"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseP256PrivateKey(tc.d)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("err = %v, want nil", err)
			case tc.wantErr != "" && (err == nil || err.Error() != tc.wantErr):
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseUncompressedRefusesOtherCurve(t *testing.T) {
	g, err := hex.DecodeString(secp256k1G)
	if err != nil {
		t.Fatal(err)
	}
	// btcec's secp256k1 is not go-ethereum's Curve value, so it is not a
	// curve this package reads; a point on it must not come back as a key.
	if _, err := ParseUncompressed(btcec.S256(), g); err == nil {
		t.Fatal("ParseUncompressed accepted a curve that is neither NIST nor go-ethereum's secp256k1")
	}
}

func TestIsPoint(t *testing.T) {
	k1, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	p256 := elliptic.P256().Params()
	p384 := elliptic.P384().Params()
	p := crypto.S256().Params().P
	// secp256k1's parameters in a bare CurveParams name y² = x³ - 3x + 7,
	// whose arithmetic ecdsa.Verify would run and panic on.
	k1params := *crypto.S256().Params()
	// secp256k1's field and generator with another b: not a curve the SDK knows.
	other := *crypto.S256().Params()
	other.B = big.NewInt(5)
	// A bare CurveParams outside the NIST sets: points on the a = -3 curve it
	// computes with, under secp256k1's parameters and under P-256's with
	// another b. ecdsa.Verify panics on either, since G is not on that curve.
	k1aX, k1aY := pointOnBareParams(&k1params)
	p256b5 := *elliptic.P256().Params()
	p256b5.B = big.NewInt(5)
	p256b5X, p256b5Y := pointOnBareParams(&p256b5)
	p256copy := *elliptic.P256().Params()
	for name, tc := range map[string]struct {
		pub  *ecdsa.PublicKey
		want bool
	}{
		"secp256k1 key":        {&k1.PublicKey, true},
		"P-256 generator":      {&ecdsa.PublicKey{Curve: elliptic.P256(), X: p256.Gx, Y: p256.Gy}, true},
		"nil":                  {nil, false},
		"zero value":           {&ecdsa.PublicKey{}, false},
		"no curve":             {&ecdsa.PublicKey{X: k1.X, Y: k1.Y}, false},
		"no Y":                 {&ecdsa.PublicKey{Curve: crypto.S256(), X: k1.X}, false},
		"secp256k1 negative X": {&ecdsa.PublicKey{Curve: crypto.S256(), X: new(big.Int).Neg(k1.X), Y: k1.Y}, false},
		"secp256k1 X plus p":   {&ecdsa.PublicKey{Curve: crypto.S256(), X: new(big.Int).Add(k1.X, p), Y: k1.Y}, false},
		// The secp256k1 curves' own checks hold some of these, which ones
		// depending on the library and the cgo build; the range check refuses
		// them in every build.
		"secp256k1 negative Y": {&ecdsa.PublicKey{Curve: crypto.S256(), X: k1.X, Y: new(big.Int).Neg(k1.Y)}, false},
		"btcec negative Y":     {&ecdsa.PublicKey{Curve: btcec.S256(), X: k1.X, Y: new(big.Int).Neg(k1.Y)}, false},
		"secp256k1 Y minus p":  {&ecdsa.PublicKey{Curve: crypto.S256(), X: k1.X, Y: new(big.Int).Sub(k1.Y, p)}, false},
		"secp256k1 X minus p":  {&ecdsa.PublicKey{Curve: crypto.S256(), X: new(big.Int).Sub(k1.X, p), Y: k1.Y}, false},
		"btcec negative X":     {&ecdsa.PublicKey{Curve: btcec.S256(), X: new(big.Int).Neg(k1.X), Y: k1.Y}, false},
		"btcec Y minus p":      {&ecdsa.PublicKey{Curve: btcec.S256(), X: k1.X, Y: new(big.Int).Sub(k1.Y, p)}, false},
		// P-256 refuses these by its own check.
		"P-256 off the curve": {&ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, false},
		"P-256 negative X":    {&ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).Neg(p256.Gx), Y: p256.Gy}, false},
		// A curve is told by its parameters, not by its Curve value.
		"P-256 generator, CurveParams":        {&ecdsa.PublicKey{Curve: p256, X: p256.Gx, Y: p256.Gy}, true},
		"P-384 generator, CurveParams":        {&ecdsa.PublicKey{Curve: p384, X: p384.Gx, Y: p384.Gy}, true},
		"secp256k1 key on btcec's curve":      {&ecdsa.PublicKey{Curve: btcec.S256(), X: k1.X, Y: k1.Y}, true},
		"secp256k1 point, P-256 CurveParams":  {&ecdsa.PublicKey{Curve: p256, X: k1.X, Y: k1.Y}, false},
		"P-256 point, secp256k1 curve":        {&ecdsa.PublicKey{Curve: crypto.S256(), X: p256.Gx, Y: p256.Gy}, false},
		"secp256k1 key on CurveParams":        {&ecdsa.PublicKey{Curve: &k1params, X: k1.X, Y: k1.Y}, false},
		"a = -3 point, secp256k1 CurveParams": {&ecdsa.PublicKey{Curve: &k1params, X: k1aX, Y: k1aY}, false},
		"a = -3 point, P-256 CurveParams b=5": {&ecdsa.PublicKey{Curve: &p256b5, X: p256b5X, Y: p256b5Y}, false},
		"P-256 generator, CurveParams copy":   {&ecdsa.PublicKey{Curve: &p256copy, X: p256.Gx, Y: p256.Gy}, true},
		"unknown curve":                       {&ecdsa.PublicKey{Curve: &other, X: k1.X, Y: k1.Y}, false},
	} {
		if got := IsPoint(tc.pub); got != tc.want {
			t.Errorf("%s: IsPoint = %v, want %v", name, got, tc.want)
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
