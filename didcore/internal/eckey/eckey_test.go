package eckey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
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

// A P-256 point read as secp256k1 is not on that curve.
func TestUncompressedBytesRefusesPointOffCurve(t *testing.T) {
	p256, err := ParseP256PrivateKey(one())
	if err != nil {
		t.Fatal(err)
	}
	wrong := p256.PublicKey
	wrong.Curve = secp256k1.S256()
	if _, err := UncompressedBytes(&wrong); err == nil {
		t.Fatal("UncompressedBytes accepted a P-256 point labelled secp256k1")
	}
	if _, err := UncompressedBytes(nil); err == nil {
		t.Fatal("UncompressedBytes accepted a nil key")
	}
}

// A key built by hand without a coordinate is refused, not dereferenced.
func TestUncompressedBytesRefusesMissingCoordinate(t *testing.T) {
	for name, curve := range map[string]elliptic.Curve{"P-256": elliptic.P256(), "secp256k1": secp256k1.S256()} {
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
	key, err := k1FromScalar(one())
	if err != nil {
		t.Fatal(err)
	}
	for name, x := range map[string]*big.Int{
		"plus 2^256": new(big.Int).Add(key.X, new(big.Int).Lsh(big.NewInt(1), 256)), //nolint:staticcheck // the test builds a bad coordinate
		"negative":   new(big.Int).Neg(key.X),                                       //nolint:staticcheck // the test builds a bad coordinate
	} {
		t.Run(name, func(t *testing.T) {
			bad := &ecdsa.PublicKey{Curve: secp256k1.S256(), X: x, Y: key.Y} //nolint:staticcheck // the test builds a bad coordinate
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

// nonSecp256k1Curves returns curves ParseUncompressed must refuse: one of
// unrelated parameters, and one near-miss per parameter secp256k1 is defined
// by, each sharing every other parameter with it.
func nonSecp256k1Curves() map[string]elliptic.Curve {
	q := secp256k1.S256().Params()
	curves := map[string]elliptic.Curve{
		"unrelated parameters": &elliptic.CurveParams{
			Name: "bogus", P: big.NewInt(23), N: big.NewInt(29),
			B: big.NewInt(1), Gx: big.NewInt(2), Gy: big.NewInt(3),
		},
	}
	for name, off := range map[string]func(*elliptic.CurveParams){
		"another B":  func(p *elliptic.CurveParams) { p.B = big.NewInt(99) },
		"another Gx": func(p *elliptic.CurveParams) { p.Gx = new(big.Int).Add(q.Gx, big.NewInt(1)) },
		"another Gy": func(p *elliptic.CurveParams) { p.Gy = new(big.Int).Add(q.Gy, big.NewInt(1)) },
		"another P":  func(p *elliptic.CurveParams) { p.P = new(big.Int).Sub(q.P, big.NewInt(2)) },
		"another N":  func(p *elliptic.CurveParams) { p.N = new(big.Int).Sub(q.N, big.NewInt(2)) },
	} {
		p := &elliptic.CurveParams{
			Name: name,
			P:    new(big.Int).Set(q.P), N: new(big.Int).Set(q.N),
			B:  new(big.Int).Set(q.B),
			Gx: new(big.Int).Set(q.Gx), Gy: new(big.Int).Set(q.Gy),
		}
		off(p)
		curves[name] = p
	}
	return curves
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

// A bare *elliptic.CurveParams stating secp256k1's parameters is read, but the
// key comes back on this package's secp256k1 value, not on the bare one: that
// object computes y² = x³ - 3x + b, so ecdsa.Verify on it would be wrong. The
// promise is in ParseUncompressed's godoc.
func TestParseUncompressedRebindsABareCurve(t *testing.T) {
	q := secp256k1.S256().Params()
	bare := &elliptic.CurveParams{
		Name: "secp256k1", BitSize: q.BitSize,
		P: new(big.Int).Set(q.P), N: new(big.Int).Set(q.N), B: new(big.Int).Set(q.B),
		Gx: new(big.Int).Set(q.Gx), Gy: new(big.Int).Set(q.Gy),
	}
	k, err := genK1()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParseUncompressed(bare, k1Point(&k.PublicKey))
	if err != nil {
		t.Fatalf("ParseUncompressed = %v, want the point to read", err)
	}
	if pub.Curve == elliptic.Curve(bare) {
		t.Error("the key came back on the bare CurveParams, whose arithmetic is not secp256k1's")
	}
	if !SamePublicKey(pub, &k.PublicKey) {
		t.Error("the key that came back is not the same point")
	}
	// The returned key must survive the arithmetic a verifier performs on it.
	if !IsPoint(pub) {
		t.Error("IsPoint refused the key that ParseUncompressed returned")
	}
}

// genK1 returns a secp256k1 key through the library this package uses, so no
// test of this module pulls in a second secp256k1 implementation. The
// interoperability of the three the SDK pins is checked in
// credential/internal/eckey, where all three are already required.
func genK1() (*ecdsa.PrivateKey, error) {
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	return priv.ToECDSA(), nil
}

// k1Point writes pub as SEC 1 uncompressed, 0x04 || X || Y.
func k1Point(pub *ecdsa.PublicKey) []byte {
	p := make([]byte, 65)
	p[0] = 4
	pub.X.FillBytes(p[1:33])
	pub.Y.FillBytes(p[33:])
	return p
}

// k1Compressed writes pub as SEC 1 compressed, 0x02 or 0x03 || X.
func k1Compressed(pub *ecdsa.PublicKey) []byte {
	p := make([]byte, 33)
	p[0] = byte(2 + pub.Y.Bit(0))
	pub.X.FillBytes(p[1:])
	return p
}

// k1FromScalar reads a secp256k1 private key from its 32-byte scalar, through
// the library this package uses.
func k1FromScalar(d []byte) (*ecdsa.PrivateKey, error) {
	if len(d) != 32 {
		return nil, errors.New("a secp256k1 private key is 32 bytes")
	}
	return secp256k1.PrivKeyFromBytes(d).ToECDSA(), nil
}

// secp256k1 is recognised by all five of its parameters. A curve that shares
// its field and order but states another equation or another generator has
// different points, and reading one as secp256k1 would hand those points to
// secp256k1 arithmetic. The near-miss per parameter is the case that matters;
// a curve of unrelated parameters is refused by any check.
func TestParseUncompressedRefusesNearMissCurves(t *testing.T) {
	g, err := hex.DecodeString(secp256k1G)
	if err != nil {
		t.Fatal(err)
	}
	for name, curve := range nonSecp256k1Curves() {
		if _, err := ParseUncompressed(curve, g); err == nil {
			t.Errorf("%s: ParseUncompressed accepted a curve that is not secp256k1", name)
		}
	}
}
