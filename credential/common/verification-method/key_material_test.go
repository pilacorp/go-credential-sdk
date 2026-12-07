package verificationmethod

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
)

// --- helpers ---

// pointOf returns pub as a SEC 1 uncompressed point (0x04 || X || Y).
func pointOf(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	point, err := eckey.UncompressedBytes(pub)
	if err != nil {
		t.Fatalf("UncompressedBytes: %v", err)
	}
	return point
}

// coordinates splits pub's point into X and Y, each the field size.
func coordinates(t *testing.T, pub *ecdsa.PublicKey) (x, y []byte) {
	t.Helper()
	point := pointOf(t, pub)
	size := (len(point) - 1) / 2
	return point[1 : 1+size], point[1+size:]
}

// samePoint reports whether two keys hold the same point.
func samePoint(t *testing.T, a, b *ecdsa.PublicKey) bool {
	t.Helper()
	return bytes.Equal(pointOf(t, a), pointOf(t, b))
}

// jwkFor builds an EC JWK with coordinates left-padded to size (RFC 7518).
func jwkFor(t *testing.T, crv string, pub *ecdsa.PublicKey, size int) *JWK {
	t.Helper()
	x, y := coordinates(t, pub)
	xb := make([]byte, size)
	yb := make([]byte, size)
	copy(xb[size-len(x):], x)
	copy(yb[size-len(y):], y)
	return &JWK{
		Kty: "EC",
		Crv: crv,
		X:   base64.RawURLEncoding.EncodeToString(xb),
		Y:   base64.RawURLEncoding.EncodeToString(yb),
	}
}

func genKey(t *testing.T, crv string) (*ecdsa.PublicKey, int) {
	t.Helper()
	switch crv {
	case "secp256k1":
		priv, err := crypto.GenerateKey()
		if err != nil {
			t.Fatalf("generate secp256k1: %v", err)
		}
		return &priv.PublicKey, 32
	case "P-256":
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate P-256: %v", err)
		}
		return &priv.PublicKey, 32
	case "P-384":
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("generate P-384: %v", err)
		}
		return &priv.PublicKey, 48
	}
	t.Fatalf("unknown curve %s", crv)
	return nil, 0
}

func newSecp256k1Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate secp256k1 key: %v", err)
	}
	return priv
}

func mustEncode(t *testing.T, pub *ecdsa.PublicKey) string {
	t.Helper()
	s, err := EncodePubMultibase(pub)
	if err != nil {
		t.Fatalf("EncodePubMultibase: %v", err)
	}
	return s
}

// --- JWK ---

// All three curves round-trip, as SEC1 uncompressed sized to the field.
func TestECPubFromJWK_AllCurves(t *testing.T) {
	for _, crv := range []string{"secp256k1", "P-256", "P-384"} {
		t.Run(crv, func(t *testing.T) {
			pub, size := genKey(t, crv)

			got, err := ECPubFromJWK(jwkFor(t, crv, pub, size))
			if err != nil {
				t.Fatalf("ECPubFromJWK: %v", err)
			}

			raw := pointOf(t, got)
			if want := 1 + 2*size; len(raw) != want {
				t.Fatalf("len = %d bytes, want %d", len(raw), want)
			}
			if !bytes.Equal(raw, pointOf(t, pub)) {
				t.Errorf("point did not round-trip")
			}
		})
	}
}

// The old version hard-coded secp256k1; a P-256 JWK must keep its curve.
func TestECPubFromJWK_KeepsCurve(t *testing.T) {
	pub, size := genKey(t, "P-256")
	got, err := ECPubFromJWK(jwkFor(t, "P-256", pub, size))
	if err != nil {
		t.Fatalf("ECPubFromJWK: %v", err)
	}
	if got.Curve != elliptic.P256() {
		t.Errorf("Curve = %v, want P-256", got.Curve.Params().Name)
	}
}

func TestECPubFromJWK_RejectsOffCurvePoint(t *testing.T) {
	pub, _ := genKey(t, "P-256")
	x, y := coordinates(t, pub)
	offCurve := append([]byte{}, y...)
	offCurve[len(offCurve)-1] ^= 1 // Y±1 is not on the curve
	bad := &JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(x),
		Y:   base64.RawURLEncoding.EncodeToString(offCurve),
	}
	if _, err := ECPubFromJWK(bad); err == nil {
		t.Fatal("ECPubFromJWK accepted an off-curve point, want error")
	}
}

func TestECPubFromJWK_RejectsBadInput(t *testing.T) {
	pub, size := genKey(t, "P-256")

	t.Run("unsupported curve", func(t *testing.T) {
		jwk := jwkFor(t, "P-521", pub, size)
		if _, err := ECPubFromJWK(jwk); err == nil {
			t.Fatal("accepted crv=P-521, want error")
		}
	})

	t.Run("unsupported kty", func(t *testing.T) {
		jwk := jwkFor(t, "P-256", pub, size)
		jwk.Kty = "OKP"
		if _, err := ECPubFromJWK(jwk); err == nil {
			t.Fatal("accepted kty=OKP, want error")
		}
	})

	t.Run("oversized coordinate", func(t *testing.T) {
		jwk := jwkFor(t, "P-256", pub, 48) // oversized for a 32-byte curve
		if _, err := ECPubFromJWK(jwk); err == nil {
			t.Fatal("accepted a 48-byte coordinate on P-256, want error")
		}
	})

	t.Run("nil", func(t *testing.T) {
		if _, err := ECPubFromJWK(nil); err == nil {
			t.Fatal("accepted a nil jwk, want error")
		}
	})
}

// RFC 7518 §6.2.1.2: a coordinate keeps its leading zeros, so one with them
// stripped is refused, as module jose refuses it.
func TestECPubFromJWK_RefusesShortCoordinate(t *testing.T) {
	var pub *ecdsa.PublicKey
	for i := 0; i < 3000 && pub == nil; i++ {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate P-256: %v", err)
		}
		if x, _ := coordinates(t, &priv.PublicKey); x[0] == 0 { // X has a leading zero byte
			pub = &priv.PublicKey
		}
	}
	if pub == nil {
		t.Fatal("no P-256 key with a short X coordinate found in 3000 tries")
	}

	x, y := coordinates(t, pub)
	jwk := &JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(bytes.TrimLeft(x, "\x00")),
		Y:   base64.RawURLEncoding.EncodeToString(bytes.TrimLeft(y, "\x00")),
	}
	if _, err := ECPubFromJWK(jwk); err == nil {
		t.Fatal("ECPubFromJWK accepted a short coordinate")
	}
	jwk.X, jwk.Y = base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y)
	got, err := ECPubFromJWK(jwk)
	if err != nil || !samePoint(t, got, pub) {
		t.Fatalf("full-size coordinates: err = %v", err)
	}
}

func TestP256PubKeyFromJWK_RejectsOtherCurves(t *testing.T) {
	pub, size := genKey(t, "P-384")
	if _, err := P256PubKeyFromJWK(jwkFor(t, "P-384", pub, size)); err == nil {
		t.Fatal("P256PubKeyFromJWK accepted a P-384 JWK, want error")
	}
}

// --- Multibase ---

// Multibase carries its curve in the multicodec prefix.
func TestECPubFromMultibase_NISTCurves(t *testing.T) {
	for _, crv := range []string{"P-256", "P-384"} {
		t.Run(crv, func(t *testing.T) {
			pub, size := genKey(t, crv)

			got, err := ECPubFromMultibase(mustEncode(t, pub))
			if err != nil {
				t.Fatalf("ECPubFromMultibase: %v", err)
			}
			if len(pointOf(t, got)) != 1+2*size {
				t.Fatalf("decoded on the wrong curve: %s", got.Curve.Params().Name)
			}
			if !samePoint(t, got, pub) {
				t.Error("key did not round-trip")
			}
		})
	}
}

// CID 1.0 defines Multikey for P-256/P-384 only; other prefixes are refused,
// secp256k1 (0xe701) and Ed25519 (0xed01) included.
func TestECPubFromMultibase_RejectsUnsupportedPrefix(t *testing.T) {
	for name, prefix := range map[string][]byte{
		"ed25519":   {0xed, 0x01},
		"secp256k1": {0xe7, 0x01},
	} {
		t.Run(name, func(t *testing.T) {
			mk := EncodeMultibaseKey(append(prefix, make([]byte, 33)...))
			if _, err := ECPubFromMultibase(mk); err == nil {
				t.Fatalf("ECPubFromMultibase accepted a %s Multikey, want error", name)
			}
		})
	}
}

// A multibase longer than the bound is refused, before base58 decoding when
// its length alone shows it. 51 bytes of 0xff take 70 characters.
func TestDecodeMultibaseKey_RefusesMoreThanAMultikey(t *testing.T) {
	for name, tt := range map[string]struct {
		s  string
		ok bool
	}{
		"51 bytes, the longest Multikey": {EncodeMultibaseKey(bytes.Repeat([]byte{0xff}, 51)), true},
		"52 bytes":                       {EncodeMultibaseKey(bytes.Repeat([]byte{0xff}, 52)), false},
		"52 zero bytes, 52 characters":   {EncodeMultibaseKey(make([]byte, 52)), false},
		// Not base58 at its end, so only the length check refuses it as too long.
		"100000 characters": {"z" + strings.Repeat("2", 100000) + "0", false},
	} {
		_, err := DecodeMultibaseKey(tt.s)
		if (err == nil) != tt.ok || (err != nil && !strings.Contains(err.Error(), "longer than")) {
			t.Errorf("%s (%d characters): err = %v, want accepted = %v", name, len(tt.s), err, tt.ok)
		}
	}
}

// --- ECPubFromVM ---

// Both secp256k1 encodings of one key must yield the same key, otherwise a
// verifier would accept a credential under one and reject it under the other.
func TestECPubFromVM_HexAndJWK(t *testing.T) {
	priv := newSecp256k1Key(t)
	pub := &priv.PublicKey

	xb, yb := coordinates(t, pub)

	cases := []struct {
		name string
		vm   VerificationMethodEntry
	}{
		{
			name: "publicKeyHex",
			vm:   VerificationMethodEntry{ID: "did:example:1#k", PublicKeyHex: "0x" + hex.EncodeToString(pointOf(t, pub))},
		},
		{
			name: "publicKeyJwk",
			vm: VerificationMethodEntry{ID: "did:example:1#k", PublicKeyJwk: &JWK{
				Kty: "EC",
				Crv: "secp256k1",
				X:   base64.RawURLEncoding.EncodeToString(xb),
				Y:   base64.RawURLEncoding.EncodeToString(yb),
			}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ECPubFromVM(&tc.vm)
			if err != nil {
				t.Fatalf("ECPubFromVM: %v", err)
			}
			if !samePoint(t, got, pub) {
				t.Error("key did not round-trip")
			}
		})
	}
}

// did/helper.go publishes publicKeyHex compressed, so that shape must parse.
func TestECPubFromVM_CompressedHex(t *testing.T) {
	priv := newSecp256k1Key(t)
	pub := &priv.PublicKey
	vm := VerificationMethodEntry{
		ID:           "did:example:1#k",
		PublicKeyHex: hex.EncodeToString(crypto.CompressPubkey(pub)),
	}

	got, err := ECPubFromVM(&vm)
	if err != nil {
		t.Fatalf("ECPubFromVM: %v", err)
	}
	if !samePoint(t, got, pub) {
		t.Error("compressed hex did not round-trip")
	}
}

// A P-256 JWK passes through, on its own curve.
func TestECPubFromVM_P256JWK(t *testing.T) {
	pub, size := genKey(t, "P-256")
	vm := VerificationMethodEntry{ID: "did:example:1#k", PublicKeyJwk: jwkFor(t, "P-256", pub, size)}

	got, err := ECPubFromVM(&vm)
	if err != nil {
		t.Fatalf("ECPubFromVM: %v", err)
	}
	if got.Curve != elliptic.P256() || !samePoint(t, got, pub) {
		t.Error("key did not round-trip on P-256")
	}
}

// A P-256 Multikey decodes on its own curve, not as secp256k1.
func TestECPubFromVM_P256Multikey(t *testing.T) {
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	pub := &p256Priv.PublicKey
	vm := VerificationMethodEntry{
		ID:                 "did:example:1#k",
		PublicKeyMultibase: mustEncode(t, pub),
	}

	got, err := ECPubFromVM(&vm)
	if err != nil {
		t.Fatalf("ECPubFromVM: %v", err)
	}
	if got.Curve != elliptic.P256() || !samePoint(t, got, pub) {
		t.Error("key did not round-trip on P-256")
	}
}

// A P-384 Multikey keeps its curve through ECPubFromVM.
func TestECPubFromVM_P384Multikey(t *testing.T) {
	pub, _ := genKey(t, "P-384")
	vm := VerificationMethodEntry{ID: "did:example:1#k", PublicKeyMultibase: mustEncode(t, pub)}

	got, err := ECPubFromVM(&vm)
	if err != nil {
		t.Fatalf("ECPubFromVM: %v", err)
	}
	if got.Curve != elliptic.P384() {
		t.Errorf("Curve = %s, want P-384", got.Curve.Params().Name)
	}
}

// NewP256MultikeyVM publishes the key in the W3C Multikey format, and the SDK
// still reads its kind from the key material rather than the type string.
func TestNewP256MultikeyVM(t *testing.T) {
	pub, _ := genKey(t, "P-256")

	vm, err := NewP256MultikeyVM("did:example:1", "key-1", pub)
	if err != nil {
		t.Fatalf("NewP256MultikeyVM: %v", err)
	}
	if vm.ID != "did:example:1#key-1" || vm.Type != "Multikey" {
		t.Errorf("vm = {%s, %s}, want {did:example:1#key-1, Multikey}", vm.ID, vm.Type)
	}
	if vm.PublicKeyMultibase != mustEncode(t, pub) {
		t.Error("publicKeyMultibase does not match the key")
	}
	if kind, ok := VMKeyKind(&vm); !ok || kind != KeyP256 {
		t.Errorf("VMKeyKind = %v (ok=%v), want P-256", kind, ok)
	}

	// The name promises P-256, so another curve must be refused rather than
	// published under a mismatched label.
	other, _ := genKey(t, "P-384")
	if _, err := NewP256MultikeyVM("did:example:1", "key-1", other); err == nil {
		t.Error("NewP256MultikeyVM accepted a P-384 key")
	}
}

func TestECPubFromVM_NoKeyMaterial(t *testing.T) {
	vm := VerificationMethodEntry{ID: "did:example:1#k"}
	if _, err := ECPubFromVM(&vm); err == nil {
		t.Fatal("ECPubFromVM on an empty VM returned no error")
	}
}

// A P-256 key built by hand without its point is refused, not dereferenced.
func TestP256KeyWithoutPointIsRefused(t *testing.T) {
	noPoint := &ecdsa.PublicKey{Curve: elliptic.P256()}
	if _, err := NewP256VM("did:example:1", "key-1", noPoint); err == nil {
		t.Error("NewP256VM accepted a key with no point")
	}
	if _, err := PubToMultikeyBytes(noPoint); err == nil {
		t.Error("PubToMultikeyBytes accepted a key with no point")
	}
}

// RFC 8812 §3.2, as module jose holds a secp256k1 JWK to it: the VC path
// refuses a key its JWK says is not for verifying signatures, and ignores a
// member it does not know, even a number no float64 holds (RFC 7517 §4).
func TestECPubFromJWK_Secp256k1MemberChecks(t *testing.T) {
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	x, y := coordinates(t, &priv.PublicKey)
	for members, ok := range map[string]bool{`"use":"sig"`: true, `"use":"enc"`: false, `"alg":"ES256"`: false, `"key_ops":["sign"]`: false, `"https://example.org/n":1e1000`: true} {
		var jwk JWK
		in := `{"kty":"EC","crv":"secp256k1","x":"` + base64.RawURLEncoding.EncodeToString(x) + `","y":"` + base64.RawURLEncoding.EncodeToString(y) + `",` + members + `}`
		if err := json.Unmarshal([]byte(in), &jwk); err != nil {
			t.Fatal(err)
		}
		if _, err := ECPubFromJWK(&jwk); (err == nil) != ok {
			t.Errorf("%s: err = %v, want accepted %v", members, err, ok)
		}
	}
}

// An RSA modulus is read from 2048 to 8192 bits: verifying costs the square
// of its size. An exponent wider than crypto/rsa takes is refused, not cut.
func TestRSAPubKeyFromJWK_Bounds(t *testing.T) {
	modulus := func(bits int) string {
		b := bytes.Repeat([]byte{0xff}, bits/8)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	e65537 := base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1})
	eWide := base64.RawURLEncoding.EncodeToString([]byte{1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1})
	e31 := base64.RawURLEncoding.EncodeToString([]byte{0x7f, 0xff, 0xff, 0xff})
	e32 := base64.RawURLEncoding.EncodeToString([]byte{0x80, 0, 0, 1})
	for name, tc := range map[string]struct {
		n, e string
		ok   bool
	}{
		"2048 bits":             {modulus(2048), e65537, true},
		"8192 bits":             {modulus(8192), e65537, true},
		"8200 bits":             {modulus(8200), e65537, false},
		"31-bit exponent":       {modulus(2048), e31, true},
		"32-bit exponent":       {modulus(2048), e32, false},
		"81-bit exponent":       {modulus(2048), eWide, false},
		"n with a leading zero": {base64.RawURLEncoding.EncodeToString(append([]byte{0}, bytes.Repeat([]byte{0xff}, 256)...)), e65537, false},
		"e with a leading zero": {modulus(2048), base64.RawURLEncoding.EncodeToString([]byte{0, 1, 0, 1}), false},
	} {
		_, err := RSAPubKeyFromJWK(&JWK{Kty: "RSA", N: tc.n, E: tc.e})
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want accepted = %v", name, err, tc.ok)
		}
	}
}

// A key member decodes as module jose decodes it: a line break, which
// encoding/base64 skips, refuses the key on the VC path as on the DC path.
func TestJWK_KeyMembersDecodeAsJose(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x, y := coordinates(t, &priv.PublicKey)
	ec := &JWK{Kty: "EC", Crv: "P-256", X: base64.RawURLEncoding.EncodeToString(x) + "\n", Y: base64.RawURLEncoding.EncodeToString(y)}
	if _, err := ECPubFromJWK(ec); err == nil {
		t.Error("EC x with a line break was read")
	}
	n := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 256))
	rsaJWK := &JWK{Kty: "RSA", N: n[:100] + "\r\n" + n[100:], E: "AQAB"}
	if _, err := RSAPubKeyFromJWK(rsaJWK); err == nil {
		t.Error("RSA n with a line break was read")
	}
}

// SEC 1 v2.0 §2.3.6: a secp256k1 coordinate is a field element, below p. One
// in [p, 2^256) passes go-ethereum's on-curve check, which reduces mod p, and
// then panics its CompressPubkey; it is refused where the key is read.
func TestSecp256k1KeyRefusesACoordinateOutsideTheField(t *testing.T) {
	p := crypto.S256().Params().P
	var x, y *big.Int
	for i := int64(1); y == nil; i++ {
		x = big.NewInt(i)
		rhs := new(big.Int).Exp(x, big.NewInt(3), p)
		rhs.Add(rhs, big.NewInt(7)).Mod(rhs, p)
		y = new(big.Int).ModSqrt(rhs, p)
	}
	xp := new(big.Int).Add(x, p) // the same point once reduced mod p
	xb, yb := xp.FillBytes(make([]byte, 32)), y.FillBytes(make([]byte, 32))
	jwk := &JWK{Kty: "EC", Crv: "secp256k1", X: base64.RawURLEncoding.EncodeToString(xb), Y: base64.RawURLEncoding.EncodeToString(yb)}
	if _, err := ECPubFromJWK(jwk); err == nil {
		t.Error("a JWK with x = x0 + p was read")
	}
	vm := &VerificationMethodEntry{Type: "EcdsaSecp256k1VerificationKey2019", PublicKeyHex: "04" + hex.EncodeToString(xb) + hex.EncodeToString(yb)}
	if _, err := ECPubFromVM(vm); err == nil {
		t.Error("a publicKeyHex with x = x0 + p was read")
	}
}

// Encoding reads the key's curve and point, so a key without them is an
// error, not a panic.
func TestPubToMultikeyBytes_KeyWithoutCurveOrPoint(t *testing.T) {
	for name, key := range map[string]*ecdsa.PublicKey{
		"zero value": {},
		"no Y":       {Curve: elliptic.P256(), X: elliptic.P256().Params().Gx},
	} {
		if _, err := PubToMultikeyBytes(key); !errors.Is(err, ErrKeyNotPoint) {
			t.Errorf("PubToMultikeyBytes %s: err = %v, want ErrKeyNotPoint", name, err)
		}
		if _, err := EncodePubMultibase(key); !errors.Is(err, ErrKeyNotPoint) {
			t.Errorf("EncodePubMultibase %s: err = %v, want ErrKeyNotPoint", name, err)
		}
	}
}
