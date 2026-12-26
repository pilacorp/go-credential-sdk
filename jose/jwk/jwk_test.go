package jwk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"maps"
	"math/big"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/pilacorp/go-credential-sdk/jose"
)

func TestJWKRoundTrip(t *testing.T) {
	p256 := newP256Key(t)
	k1 := newSecpKey(t)
	for name, key := range map[string]*ecdsa.PublicKey{"P-256": p256, "secp256k1": k1} {
		t.Run(name, func(t *testing.T) {
			jwk, err := FromPublicKey(key)
			if err != nil {
				t.Fatal(err)
			}
			if len(jwk) != 4 || jwk["kty"] != "EC" || jwk["crv"] != name {
				t.Fatalf("got %v, want kty, crv=%s, x, y only", jwk, name)
			}
			got, err := ToPublicKey(jwk)
			if err != nil {
				t.Fatal(err)
			}
			back := got.(*ecdsa.PublicKey)
			if back.X.Cmp(key.X) != 0 || back.Y.Cmp(key.Y) != 0 {
				t.Fatal("round trip changed the key")
			}
		})
	}
}

func TestToPublicKeySecp256k1UsesDecredCurve(t *testing.T) {
	k1 := newSecpKey(t)
	jwk, _ := FromPublicKey(k1)
	got, err := ToPublicKey(jwk)
	if err != nil {
		t.Fatal(err)
	}
	back := got.(*ecdsa.PublicKey)
	if back.Curve != secp256k1.S256() {
		t.Fatalf("curve %T, want secp256k1.S256()", back.Curve)
	}
}

// keyWithLeadingZeroX returns a P-256 key whose x starts with a zero byte, so
// a JWK writer that strips it produces a 31-byte x for the same point.
func keyWithLeadingZeroX(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	for range 20000 {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if priv.X.BitLen() <= 248 {
			return &priv.PublicKey
		}
	}
	t.Fatal("no key with a leading zero byte in x")
	return nil
}

func TestToPublicKeyRejectsStrippedLeadingZero(t *testing.T) {
	key := keyWithLeadingZeroX(t)
	jwk, err := FromPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if x, _ := jose.DecodeSegment(jwk["x"].(string)); len(x) != 32 {
		t.Fatalf("FromPublicKey wrote %d-byte x, want 32 (left-padded)", len(x))
	}
	jwk["x"] = jose.EncodeSegment(key.X.Bytes()) // 31 bytes, same point
	_, err = ToPublicKey(jwk)
	wantErr(t, err, ErrBadKey)
}

func TestToPublicKeyRejectsPointNotOnCurve(t *testing.T) {
	p256 := newP256Key(t)
	k1 := newSecpKey(t)
	for _, key := range []*ecdsa.PublicKey{p256, k1} {
		jwk, _ := FromPublicKey(key)
		y := new(big.Int).Add(key.Y, big.NewInt(1))
		yb := make([]byte, 32)
		y.FillBytes(yb)
		jwk["y"] = jose.EncodeSegment(yb)
		_, err := ToPublicKey(jwk)
		wantErr(t, err, ErrBadKey)
	}
}

func TestToPublicKeyRejects(t *testing.T) {
	p256 := newP256Key(t)
	base, _ := FromPublicKey(p256)
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for kk, vv := range base {
			m[kk] = vv
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	// unsupported: kty or crv is a string ToPublicKey does not convert, so the
	// JWK may be valid; the others are not valid public keys. Each refusal
	// matches exactly one of the two errors.
	for name, tc := range map[string]struct {
		jwk         map[string]any
		unsupported bool
	}{
		"private key d": {with("d", "AAAA"), false},
		"private key p": {with("p", "AAAA"), false},
		"secret key k":  {with("k", "AAAA"), false},
		"kty RSA":       {with("kty", "RSA"), true},
		"kty missing":   {with("kty", nil), false},
		"crv P-384":     {with("crv", "P-384"), true},
		"crv missing":   {with("crv", nil), false},
		"x not string":  {with("x", 1), false},
		"x bad base64":  {with("x", "QR"), false},
		"y missing":     {with("y", nil), false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ToPublicKey(tc.jwk)
			if err == nil || errors.Is(err, jose.ErrUnsupportedKey) != tc.unsupported || errors.Is(err, ErrBadKey) == tc.unsupported {
				t.Errorf("got %v, want jose.ErrUnsupportedKey %v and ErrBadKey %v", err, tc.unsupported, !tc.unsupported)
			}
		})
	}
	_, err := ToPublicKey(nil)
	wantErr(t, err, ErrBadKey)
}

func TestFromPublicKeyRejectsBadKeys(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p256 := newP256Key(t)
	off := &ecdsa.PublicKey{Curve: p256.Curve, X: p256.X, Y: new(big.Int).Add(p256.Y, big.NewInt(1))}
	for name, tc := range map[string]struct {
		key  crypto.PublicKey
		want error
	}{
		"nil":       {(*ecdsa.PublicKey)(nil), ErrBadKey},
		"off curve": {off, ErrBadKey},
		"P-384":     {&p384.PublicKey, jose.ErrUnsupportedKey},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := FromPublicKey(tc.key)
			wantErr(t, err, tc.want)
		})
	}
}

// A secp256k1 key built on another implementation of the curve (go-ethereum's,
// here a copy of the parameters) is recognised by its parameters.
func TestCurveRecognisedByParameters(t *testing.T) {
	k1 := newSecpKey(t)
	params := *secp256k1.S256().Params()
	foreign := &ecdsa.PublicKey{Curve: &params, X: k1.X, Y: k1.Y}
	jwk, err := FromPublicKey(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if jwk["crv"] != "secp256k1" {
		t.Fatalf("crv %v, want secp256k1", jwk["crv"])
	}
}

func TestCrvOfInvalidKindPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("no panic for an invalid curve kind")
		}
	}()
	crvOf(0)
}

// RFC 8812 §3.2: a JWK for ES256K is checked on alg, use and key_ops when
// present. ToPublicKey gives a key to verify with, so key_ops must include
// "verify".
func TestToPublicKeySecp256k1MemberChecks(t *testing.T) {
	base, _ := FromPublicKey(newSecpKey(t))
	with := func(k string, v any) map[string]any {
		m := map[string]any{k: v}
		for kk, vv := range base {
			m[kk] = vv
		}
		return m
	}
	for name, tc := range map[string]struct {
		jwk map[string]any
		ok  bool
	}{
		"alg ES256K": {with("alg", "ES256K"), true},
		"alg ES256":  {with("alg", "ES256"), false},
		"alg es256k": {with("alg", "es256k"), false}, // RFC 7517 §4.4: case-sensitive
		"alg number": {with("alg", 1), false},
		"use sig":    {with("use", "sig"), true},
		"use enc":    {with("use", "enc"), false},
		"use null":   {with("use", nil), false},

		"key_ops [verify]":         {with("key_ops", []any{"verify"}), true},
		"key_ops [sign, verify]":   {with("key_ops", []any{"sign", "verify"}), true},
		"key_ops []string{verify}": {with("key_ops", []string{"verify"}), false}, // not a decoded JSON array
		"key_ops [sign]":           {with("key_ops", []any{"sign"}), false},
		"key_ops []":               {with("key_ops", []any{}), false},
		"key_ops [Verify]":         {with("key_ops", []any{"Verify"}), false}, // RFC 7517 §4.3: case-sensitive
		"key_ops not an array":     {with("key_ops", "verify"), false},
		"key_ops holding an array": {with("key_ops", []any{[]any{}, "verify"}), true},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ToPublicKey(tc.jwk)
			if tc.ok && err != nil {
				t.Fatalf("got %v, want the key", err)
			}
			if !tc.ok {
				wantErr(t, err, ErrBadKey)
			}
		})
	}
}

// CheckMembers holds a JWK to ToPublicKey's member rules without reading its
// key: the private class on every curve, RFC 8812 §3.2 on secp256k1 only.
func TestCheckMembers(t *testing.T) {
	secp, _ := FromPublicKey(newSecpKey(t))
	p256, _ := FromPublicKey(newP256Key(t))
	with := func(base map[string]any, k string, v any) map[string]any {
		m := map[string]any{k: v}
		for kk, vv := range base {
			m[kk] = vv
		}
		return m
	}
	for name, tc := range map[string]struct {
		jwk map[string]any
		ok  bool
	}{
		"secp256k1 use sig": {with(secp, "use", "sig"), true},
		"secp256k1 use enc": {with(secp, "use", "enc"), false},
		"P-256 use enc":     {with(p256, "use", "enc"), true},
		"P-256 private qi":  {with(p256, "qi", "AAAA"), false},
		"no key material":   {map[string]any{"kty": "EC", "k": "AAAA"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := CheckMembers(tc.jwk)
			if tc.ok && err != nil {
				t.Fatalf("got %v, want nil", err)
			}
			if !tc.ok {
				wantErr(t, err, ErrBadKey)
			}
		})
	}
	if !IsPrivateMember("dp") || IsPrivateMember("D") || IsPrivateMember("kid") {
		t.Fatal("IsPrivateMember: want dp private, D and kid not")
	}
}

// RFC 7517 §4.2 to §4.4: a JWK that says it is not for verifying signatures, or
// for another algorithm than its curve has, gives no verification key.
func TestToVerificationKey(t *testing.T) {
	for _, tc := range []struct {
		name, alg, otherAlg string
		key                 *ecdsa.PublicKey
	}{
		{"P-256", "ES256", "ES256K", newP256Key(t)},
		{"secp256k1", "ES256K", "ES256", newSecpKey(t)},
	} {
		base, err := FromPublicKey(tc.key)
		if err != nil {
			t.Fatal(err)
		}

		with := func(k string, v any) map[string]any {
			m := maps.Clone(base)
			m[k] = v

			return m
		}

		for name, m := range map[string]map[string]any{
			"no member":              base,
			"alg":                    with("alg", tc.alg),
			"use sig":                with("use", "sig"),
			"key_ops with verify":    with("key_ops", []any{"sign", "verify"}),
			"kid, which is not read": with("kid", 1),
		} {
			got, err := ToVerificationKey(m)
			if err != nil || !tc.key.Equal(got) {
				t.Errorf("%s, %s: %v, %v", tc.name, name, got, err)
			}
		}

		for name, m := range map[string]map[string]any{
			"alg of the other curve": with("alg", tc.otherAlg),
			"alg ECDH-ES":            with("alg", "ECDH-ES"),
			"alg null":               with("alg", nil),
			"use enc":                with("use", "enc"),
			"use null":               with("use", nil),
			"key_ops without verify": with("key_ops", []any{"sign"}),
			"key_ops empty":          with("key_ops", []any{}),
			"key_ops a string":       with("key_ops", "verify"),
			"private key":            with("d", "AAAA"),
		} {
			_, err := ToVerificationKey(m)
			if !errors.Is(err, ErrBadKey) {
				t.Errorf("%s, %s: %v, want ErrBadKey", tc.name, name, err)
			}
		}

		_, err = ToVerificationKey(with("crv", "P-384"))
		wantErr(t, err, jose.ErrUnsupportedKey)
	}
}
