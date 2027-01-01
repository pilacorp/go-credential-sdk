package didcore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"testing"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// keyName must give one key one name whoever read it, and never give two keys
// of different curves the same name: a point is on exactly one of the curves
// this SDK reads, so the SEC 1 bytes alone separate them.
func TestKeyName_OneKeyOneName(t *testing.T) {
	k, err := newK1Key(t), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	// the same secp256k1 key written three ways a document may carry it
	hexVM := &VerificationMethodEntry{
		ID: "did:example:a#k", Type: "EcdsaSecp256k1VerificationKey2019",
		PublicKeyHex: hex.EncodeToString(k1Uncompressed(&k.PublicKey)),
	}
	compressedVM := &VerificationMethodEntry{
		ID: "did:example:a#k", Type: "EcdsaSecp256k1VerificationKey2019",
		PublicKeyHex: hex.EncodeToString(k1Compressed(&k.PublicKey)),
	}
	a, ok := keyName(hexVM)
	if !ok {
		t.Fatal("keyName refused the uncompressed form")
	}
	b, ok := keyName(compressedVM)
	if !ok {
		t.Fatal("keyName refused the compressed form")
	}
	if a != b {
		t.Error("the same key written two ways has two names")
	}

	// The name must not depend on which library read the key: Curve.Params().Name
	// is "" for go-ethereum's secp256k1 built with cgo and "secp256k1" without,
	// while decred and btcec always say "secp256k1". One point, one name.
	// The name must not be taken from Params().Name: go-ethereum reports "" for
	// secp256k1 built with cgo while decred and btcec report "secp256k1", so a
	// name holding it would differ per library. nameOfKey is asked directly
	// here, because ParseUncompressed rebinds every such value to one curve and
	// would hide the difference.
	// IsPoint refuses a bare CurveParams of secp256k1, since its arithmetic is
	// not secp256k1's, so the stand-in for another library's value is the real
	// curve under a type that reports another Name.
	k1 := secp256k1.S256()
	for name, curve := range map[string]elliptic.Curve{
		"decred's own value": k1,
		"Name empty":         namedCurve{Curve: k1, name: ""},
		"Name secp256k1":     namedCurve{Curve: k1, name: "secp256k1"},
	} {
		got, ok := nameOfKey(&ecdsa.PublicKey{Curve: curve, X: k.PublicKey.X, Y: k.PublicKey.Y})
		if !ok {
			t.Errorf("%s: nameOfKey refused the key", name)
			continue
		}
		if got != a {
			t.Errorf("%s: the same point under this curve value has another name", name)
		}
	}

	// a P-256 key must not share a name with it
	p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256VM, err := NewP256VM("did:example:a", "k2", &p.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := keyName(&p256VM)
	if !ok {
		t.Fatal("keyName refused a P-256 key")
	}
	if c == a {
		t.Error("a P-256 key shares its name with a secp256k1 key")
	}
}

// namedCurve is a real curve under another Params().Name, standing for the
// Curve value of another library: go-ethereum reports "" for secp256k1 built
// with cgo, decred and btcec report "secp256k1". The arithmetic is the real
// curve's, so IsPoint accepts a key on it.
type namedCurve struct {
	elliptic.Curve
	name string
}

func (c namedCurve) Params() *elliptic.CurveParams {
	p := *c.Curve.Params()
	p.Name = c.name
	return &p
}
