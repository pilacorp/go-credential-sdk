package ecpoint

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

func TestOnSecp256k1(t *testing.T) {
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s256 := crypto.S256()
	p := s256.Params().P
	// secp256k1's parameters in a bare CurveParams: the key is read with
	// go-ethereum's arithmetic, so a secp256k1 point on it is a point and a
	// point on the a = -3 curve CurveParams computes with is not.
	params := *s256.Params()
	aX, aY := pointOnBareParams(&params)
	for name, tc := range map[string]struct {
		pub  *ecdsa.PublicKey
		want bool
	}{
		"key":                         {&k.PublicKey, true},
		"key on CurveParams":          {&ecdsa.PublicKey{Curve: &params, X: k.X, Y: k.Y}, true},
		"a = -3 point on CurveParams": {&ecdsa.PublicKey{Curve: &params, X: aX, Y: aY}, false},
		"nil":                         {nil, false},
		"no curve":                    {&ecdsa.PublicKey{X: k.X, Y: k.Y}, false},
		"P-256 curve":                 {&ecdsa.PublicKey{Curve: elliptic.P256(), X: k.X, Y: k.Y}, false},
		"no X":                        {&ecdsa.PublicKey{Curve: s256, Y: k.Y}, false},
		"negative X":                  {&ecdsa.PublicKey{Curve: s256, X: new(big.Int).Neg(k.X), Y: k.Y}, false},
		"X plus p":                    {&ecdsa.PublicKey{Curve: s256, X: new(big.Int).Add(k.X, p), Y: k.Y}, false},
		"Y plus p":                    {&ecdsa.PublicKey{Curve: s256, X: k.X, Y: new(big.Int).Add(k.Y, p)}, false},
		// go-ethereum's IsOnCurve holds these (x - p only with cgo), so only
		// the range check refuses them.
		"X minus p":     {&ecdsa.PublicKey{Curve: s256, X: new(big.Int).Sub(k.X, p), Y: k.Y}, false},
		"Y minus p":     {&ecdsa.PublicKey{Curve: s256, X: k.X, Y: new(big.Int).Sub(k.Y, p)}, false},
		"off the curve": {&ecdsa.PublicKey{Curve: s256, X: big.NewInt(5), Y: big.NewInt(7)}, false},
	} {
		if got := OnSecp256k1(tc.pub); got != tc.want {
			t.Errorf("%s: OnSecp256k1 = %v, want %v", name, got, tc.want)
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
