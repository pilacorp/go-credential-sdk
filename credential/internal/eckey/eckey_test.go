package eckey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/hex"
	"math/big"
	"testing"

	btcec "github.com/btcsuite/btcd/btcec/v2"
	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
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
// secp256k1 is recognised by its parameters, not by which library's Curve
// value it is, so the generator reads back as a key from every implementation
// this SDK pins. A curve whose parameters are neither NIST's nor secp256k1's is
// still refused.
func TestParseUncompressedReadsEveryImplementation(t *testing.T) {
	g, err := hex.DecodeString(secp256k1G)
	if err != nil {
		t.Fatal(err)
	}
	for name, curve := range map[string]elliptic.Curve{
		"go-ethereum": crypto.S256(),
		"btcec":       btcec.S256(),
		"decred":      secp256k1.S256(),
	} {
		pub, err := ParseUncompressed(curve, g)
		if err != nil {
			t.Errorf("%s: ParseUncompressed = %v, want the generator to read as a key", name, err)
			continue
		}
		if !SamePublicKey(pub, &ecdsa.PublicKey{Curve: crypto.S256(), X: pub.X, Y: pub.Y}) {
			t.Errorf("%s: the key read is not the same point", name)
		}
	}
}

// nonSecp256k1Curves returns curves ParseUncompressed must refuse: one of
// unrelated parameters, and one near-miss per parameter secp256k1 is defined
// by, each sharing every other parameter with it.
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
// Expected values come from that sentence, not from how SamePublicKey
// computes: every pair below is the same point, so every pair is the same key.
func TestSamePublicKey_AcrossImplementations(t *testing.T) {
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	point := crypto.FromECDSAPub(&priv.PublicKey)

	// The same key as each library hands it over.
	geth := &priv.PublicKey
	btc, err := btcec.ParsePubKey(crypto.CompressPubkey(geth))
	if err != nil {
		t.Fatal(err)
	}
	dcr, err := secp256k1.ParsePubKey(crypto.CompressPubkey(geth))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseUncompressed(btcec.S256(), point)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]*ecdsa.PublicKey{
		"go-ethereum":       geth,
		"btcec":             btc.ToECDSA(),
		"decred":            dcr.ToECDSA(),
		"ParseUncompressed": parsed,
	}
	for an, a := range keys {
		for bn, b := range keys {
			if !SamePublicKey(a, b) {
				t.Errorf("%s vs %s: SamePublicKey = false, want true (the same point)", an, bn)
			}
		}
	}

	// A different key is not the same key, through every library.
	other, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for an, a := range keys {
		if SamePublicKey(a, &other.PublicKey) {
			t.Errorf("%s vs another key: SamePublicKey = true, want false", an)
		}
	}

	// A key SamePublicKey cannot encode is not the same as anything, itself
	// included: nil, no curve, no coordinate.
	for name, bad := range map[string]*ecdsa.PublicKey{
		"nil":         nil,
		"no curve":    {X: geth.X, Y: geth.Y},
		"no Y":        {Curve: crypto.S256(), X: geth.X},
		"not a point": {Curve: crypto.S256(), X: big.NewInt(1), Y: big.NewInt(1)},
	} {
		if SamePublicKey(bad, geth) || SamePublicKey(geth, bad) || SamePublicKey(bad, bad) {
			t.Errorf("%s: SamePublicKey = true, want false", name)
		}
	}
}

// A bare *elliptic.CurveParams stating secp256k1's parameters is read, but the
// key comes back on this package's secp256k1 value, not on the bare one: that
// object computes y² = x³ - 3x + b, so ecdsa.Verify on it would be wrong. The
// promise is in ParseUncompressed's godoc.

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
