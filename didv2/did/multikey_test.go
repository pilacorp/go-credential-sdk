package did

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/mr-tron/base58"

	"github.com/pilacorp/go-credential-sdk/didcore"
)

// The public keys CID 1.0 prints as Multikey: Ed25519, P-256, P-384, SM2 and
// BLS12-381.
var w3cPublicMultikeys = map[string]string{
	"Ed25519":   "z6MkmM42vxfqZQsv4ehtTjFFxQ4sQKS2w6WR7emozFAn5cxu",
	"P-256":     "zDnaerx9CtbPJ1q36T5Ln5wYt3MQYeGRG5ehnPAmxcf5mDZpv",
	"P-384":     "z82LkvCwHNreneWpsgPEbV3gu1C6NFJEBg4srfJ5gdxEsMGRJUz2sG9FE42shbn2xkZJh54",
	"SM2":       "zEPJc1vCfbG2aoZn8f3U8ggYRL4ZFfF63ZA3qFSk81WJxnCQr",
	"BLS12-381": "zUC7EK3ZakmukHhuncwkbySmomv3FmrkmS36E4Ks5rsb6VQSRpoCrx6Hb8e2Nk6UvJFSdyw9NK1scFXJp21gNNYFjVWNgaqyGnkyhtagagCpQb5B7tagJu3HDbjQ8h5ypoHjwBb",
}

// otherHexLong is the uncompressed base point of secp256k1 (SEC 2 §2.4.1).
const otherHexLong = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
	"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"

func bytesOf(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}

	return raw
}

// multikeyOf writes header, two bytes as hex, and key as a Multikey.
func multikeyOf(t *testing.T, header string, key []byte) string {
	t.Helper()

	return "z" + base58.Encode(append(bytesOf(t, header), key...))
}

// publishCalls are the ways a method enters a document that will be published.
func publishCalls(vm VerificationMethod) map[string]func() (*DIDDocument, error) {
	return map[string]func() (*DIDDocument, error){
		"validate": func() (*DIDDocument, error) {
			doc := docWith(hexVM("#key-1", kHex))
			doc.VerificationMethod = append(doc.VerificationMethod, vm)
			return doc, doc.Validate()
		},
		"add": func() (*DIDDocument, error) {
			doc := docWith(hexVM("#key-1", kHex))
			_, err := doc.AddVerificationMethod(vm, nil)
			return doc, err
		},
		"rotate": func() (*DIDDocument, error) {
			doc := docWith(hexVM("#key-1", kHex))
			_, err := doc.RotateVerificationMethod("#key-1", vm, "", t2)
			return doc, err
		},
	}
}

// refusedUnlessRevoked checks that no call publishes vm, that each error holds
// want and not secret, and that Validate accepts the method once revoked: it
// was published before, and did-registrar does not let it be dropped.
func refusedUnlessRevoked(t *testing.T, vm VerificationMethod, want, secret string) {
	t.Helper()
	for name, call := range publishCalls(vm) {
		doc, err := call()
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %q does not hold %q", name, err, want)
		}
		if secret != "" && strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error shows the key text", name)
		}
		if name != "validate" && (len(doc.VerificationMethod) != 1 || doc.VerificationMethod[0].Revoked != nil) {
			t.Errorf("%s: the refused call changed the document", name)
		}
	}

	for name, call := range publishCalls(revoked(vm, "keyCompromise", t1)) {
		if _, err := call(); (err == nil) != (name == "validate") {
			t.Errorf("%s of the revoked method: %v", name, err)
		}
	}
}

func TestPublicKeyTextIsAccepted(t *testing.T) {
	vms := map[string]VerificationMethod{
		"hex that is no point": hexVM("#key-9", "0x02aa"),
		"hex of 56 digits":     hexVM("#key-9", strings.Repeat("5a", 28)),
		"60 letters, not hex":  hexVM("#key-9", strings.Repeat("xy", 30)),
		"SM2 marked 03":        multikeyVM("#key-9", multikeyOf(t, "862403", bytes.Repeat([]byte{0x5a}, 32))),
		"secp256k1 Multikey":   multikeyVM("#key-9", multikeyOf(t, "e701", bytesOf(t, otherHex))),
	}
	for name, key := range w3cPublicMultikeys {
		vms[name] = multikeyVM("#key-9", key)
	}
	for name, vm := range vms {
		for call, publish := range publishCalls(vm) {
			if _, err := publish(); err != nil {
				t.Errorf("%s: %s: %v", name, call, err)
			}
		}
	}
}

// CID 1.0 §2.2.2: a Multikey expected to be public that does not start with a
// known public key header is an error. A key in a document is public for good.
func TestPrivateOrMalformedKeyTextIsRefused(t *testing.T) {
	secret := bytes.Repeat([]byte{0x5a}, 32)
	key33 := append([]byte{0x02}, secret...)
	offCurve := append([]byte{0x02}, bytes.Repeat([]byte{0xff}, 32)...)
	hexSecret := strings.Repeat("5a", 32)

	multikeys := map[string]string{
		"Ed25519 private":          multikeyOf(t, "8026", secret),
		"P-256 private":            multikeyOf(t, "8626", secret),
		"P-384 private":            multikeyOf(t, "8726", bytes.Repeat([]byte{0x5a}, 48)),
		"BLS12-381 private":        multikeyOf(t, "8030", secret),
		"SM2 private":              multikeyOf(t, "9026", secret),
		"secp256k1 private":        multikeyOf(t, "8126", secret),
		"private without a header": multikeyOf(t, "", secret),
		"one byte":                 multikeyOf(t, "80", nil),
		"no bytes":                 "z",
		"P-256, 32 bytes":          multikeyOf(t, "8024", secret),
		"P-256, 34 bytes":          multikeyOf(t, "8024", append(key33, 0)),
		"Ed25519, 33 bytes":        multikeyOf(t, "ed01", key33),
		"P-384, 48 bytes":          multikeyOf(t, "8124", bytes.Repeat([]byte{2}, 48)),
		"SM2, 32 bytes":            multikeyOf(t, "8624", secret),
		"BLS12-381, 48 bytes":      multikeyOf(t, "eb01", bytes.Repeat([]byte{2}, 48)),
		"uncompressed secp256k1":   multikeyOf(t, "e701", bytesOf(t, otherHexLong)),
		"uncompressed P-256":       pMultikeyLong,
		"P-256, not on the curve":  multikeyOf(t, "8024", offCurve),
		"secp256k1, not on it":     multikeyOf(t, "e701", offCurve),
		"P-384, not on the curve":  multikeyOf(t, "8124", append([]byte{0x02}, bytes.Repeat([]byte{0xff}, 48)...)),
		"P-384, a padded secret":   multikeyOf(t, "812400", bytes.Repeat([]byte{0x5a}, 48)),
		"SM2, a padded secret":     multikeyOf(t, "862400", secret),
		"SM2, uncompressed mark":   multikeyOf(t, "8624", append([]byte{0x04}, secret...)),
		"BLS12-381, uncompressed":  multikeyOf(t, "eb01", bytes.Repeat([]byte{0x5a}, 96)),
		"base64url":                "u" + w3cPublicMultikeys["Ed25519"][1:],
		"no z":                     w3cPublicMultikeys["Ed25519"][1:],
		"another header, no key":   multikeyOf(t, "8026", nil),
		"space before":             " " + w3cPublicMultikeys["P-256"],
		"space after":              w3cPublicMultikeys["P-256"] + " ",
		"not base58":               w3cPublicMultikeys["P-256"] + "0",
		"1 MB":                     "z" + strings.Repeat("2", 1<<20),
	}
	for name, key := range multikeys {
		t.Run(name, func(t *testing.T) {
			secret := key
			if len(key) < 8 { // too short to tell from the words of the error
				secret = ""
			}
			vm := multikeyVM("#key-9", key)
			refusedUnlessRevoked(t, vm, "a private key must never be published", secret)
			refusedUnlessRevoked(t, vm, `#key-9"`, "")
		})
	}

	hexes := map[string]string{
		"32 bytes":                hexSecret,
		"with 0x":                 "0x" + hexSecret,
		"upper case":              "0X" + strings.ToUpper(hexSecret),
		"white space around":      " " + hexSecret + "\n",
		"leading zero dropped":    hexSecret[1:],
		"leading 00":              "00" + hexSecret,
		"57 digits":               hexSecret[:57],
		"24 leading bits of zero": strings.Repeat("0", 6) + hexSecret[:58],
		"0x twice":                "0x0x" + hexSecret,
		"a space after 0x":        "0x " + hexSecret,
		"a line break inside":     hexSecret[:32] + "\n" + hexSecret[32:],
		"colons":                  strings.Repeat("5a:", 31) + "5a",
		"quotes":                  `"` + hexSecret + `"`,
		"a letter of two bytes":   hexSecret + "\u0161", // its low byte is "a"
	}
	for name, key := range hexes {
		t.Run("publicKeyHex "+name, func(t *testing.T) {
			vm := hexVM("#key-9", key)
			refusedUnlessRevoked(t, vm, "a private key must never be published", strings.TrimSpace(key))
			refusedUnlessRevoked(t, vm, `#key-9"`, "")
		})
	}
}

// Base58 decoding is quadratic: text longer than any key is refused undecoded.
func TestLongMultikeyIsNotDecoded(t *testing.T) {
	// "0" is no base58 character, which only decoding would report.
	err := didcore.CheckPublicMultikey("z" + strings.Repeat("0", 135)) // 135: the longest Multikey a BLS12-381 key makes
	if err == nil || strings.Contains(err.Error(), "is not base58btc text") {
		t.Errorf("error %v, want the one about length", err)
	}
}

// Only Validate meets a document that may be published already, so only it
// suggests a revocation, and only of a private key: revoking a public key in a
// wrong form can revoke the other methods of that key.
func TestOnlyValidateSuggestsRevoking(t *testing.T) {
	const remedy = "remove the method or publish its public key in an accepted form; only if a published document shows a private key here, revoke the method instead with the reason keyCompromise"
	for form, vm := range map[string]VerificationMethod{
		"a private key":              hexVM("#key-9", strings.Repeat("5a", 32)),
		"an uncompressed public key": multikeyVM("#key-9", pMultikeyLong),
	} {
		for name, call := range publishCalls(vm) {
			_, err := call()
			if err == nil || strings.Contains(err.Error(), remedy) != (name == "validate") {
				t.Errorf("%s: %s: %v", form, name, err)
			}
		}
	}
}
