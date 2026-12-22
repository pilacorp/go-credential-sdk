package did

import (
	"errors"
	"strings"
	"testing"
)

// Two methods hold the same key when curve and point are equal, however the key
// is written, so revoking one revokes the other.
func TestRevoke_LinksEverySpellingOfAKey(t *testing.T) {
	noAlg := kJWK()
	delete(noAlg, "alg")

	pairs := map[string][2]VerificationMethod{
		"upper case hex with 0X and JWK":           {hexVM("#a", "0X04"+kHexUpper), jsonWebKeyVM("#b", kJWK())},
		"hex with 0x and JWK":                      {hexVM("#a", "0x"+kHex), jsonWebKeyVM("#b", kJWK())},
		"hex without 04 and JWK":                   {hexVM("#a", kXY), jsonWebKeyVM("#b", kJWK())},
		"hex with white space and JWK":             {hexVM("#a", " "+kHex+"\n"), jsonWebKeyVM("#b", kJWK())},
		"secp256k1 Multikey and hex":               {multikeyVM("#a", kMultikey), hexVM("#b", kHex)},
		"uncompressed secp256k1 Multikey and hex":  {multikeyVM("#a", kMultikeyLong), hexVM("#b", kHex)},
		"P-256 Multikey and JWK":                   {multikeyVM("#a", pMultikey), jsonWebKeyVM("#b", pJWK())},
		"uncompressed P-256 Multikey and JWK":      {multikeyVM("#a", pMultikeyLong), jsonWebKeyVM("#b", pJWK())},
		"Multikey with white space and JWK":        {multikeyVM("#a", "\t"+pMultikey+" "), jsonWebKeyVM("#b", pJWK())},
		"uncompressed Multikey in space and JWK":   {multikeyVM("#a", "  "+kMultikeyLong+"  "), jsonWebKeyVM("#b", kJWK())},
		"hex and JWK that Validate refuses":        {hexVM("#a", kHex), jsonWebKeyVM("#b", noAlg)},
		"hex that is no point, in two spellings":   {hexVM("#a", "0x02AA"), hexVM("#b", " 02aa")},
		"multibase that is no point, twice":        {multikeyVM("#a", "zabc "), multikeyVM("#b", "zabc")},
		"multibase longer than any point, twice":   {multikeyVM("#a", "z"+strings.Repeat("2", 200)), multikeyVM("#b", "z"+strings.Repeat("2", 200))},
		"one method with hex and JWK, read as hex": {withJWK(hexVM("#a", kHex), pJWK()), multikeyVM("#b", kMultikey)},
	}
	for name, vms := range pairs {
		t.Run(name, func(t *testing.T) {
			for _, kid := range []string{"#a", "#b"} {
				doc := docWith(vms[0], vms[1])
				if err := doc.RevokeVerificationMethod(kid, "superseded", t1); err != nil {
					t.Fatalf("revoke %s: %v", kid, err)
				}
				wantRevoked(t, doc, "#a", "superseded", t1)
				wantRevoked(t, doc, "#b", "superseded", t1)
			}
		})
	}
}

// Methods that do not hold one key keep their own state.
func TestRevoke_LeavesOtherKeysAlone(t *testing.T) {
	flipped := kHex[:1] + "3" + kHex[2:] // the point with the other y
	asP256 := kJWK()
	asP256["crv"] = "P-256"
	offCurve := kJWK()
	offCurve["y"] = kX

	pairs := map[string][2]VerificationMethod{
		"two keys":                               {hexVM("#a", kHex), hexVM("#b", otherHex)},
		"a point and its negative":               {hexVM("#a", kHex), hexVM("#b", flipped)},
		"two curves":                             {jsonWebKeyVM("#a", kJWK()), jsonWebKeyVM("#b", pJWK())},
		"one JWK with another curve name":        {hexVM("#a", kHex), jsonWebKeyVM("#b", asP256)},
		"JWK with no point, twice":               {jsonWebKeyVM("#a", offCurve), jsonWebKeyVM("#b", offCurve)},
		"no key, twice":                          {hexVM("#a", ""), hexVM("#b", "")},
		"one unreadable text in two fields":      {hexVM("#a", "zabc"), multikeyVM("#b", "zabc")},
		"base58 in another case":                 {multikeyVM("#a", "zabc"), multikeyVM("#b", "zABC")},
		"Multikey of 64 bytes after the prefix":  {multikeyVM("#a", kMultikey64), hexVM("#b", kHex)},
		"text of a Multikey without its z":       {multikeyVM("#a", kMultikey[1:]), hexVM("#b", kHex)},
		"base58 behind another multibase letter": {multikeyVM("#a", "m"+kMultikey[1:]), hexVM("#b", kHex)},
		"hex whose length is no point's, longer": {hexVM("#a", kHex+"00"), hexVM("#b", kHex)},
	}
	for name, vms := range pairs {
		t.Run(name, func(t *testing.T) {
			doc := docWith(vms[0], vms[1])
			if err := doc.RevokeVerificationMethod("#a", "superseded", t1); err != nil {
				t.Fatal(err)
			}
			wantRevoked(t, doc, "#a", "superseded", t1)
			wantValid(t, doc, "#b")
		})
	}
}

func TestAddVerificationMethod_RefusesAKeyAlreadyHeldInTheForm(t *testing.T) {
	cases := map[string]struct {
		vm     VerificationMethod
		holder string
	}{
		"JWK again":                {jsonWebKeyVM("#key-4", kJWK()), "#key-3"},
		"hex with a space after":   {hexVM("#key-4", kHex+" "), "#key-1"},
		"64-byte hex":              {hexVM("#key-4", kXY), "#key-1"},
		"uncompressed hex":         {hexVM("#key-4", "04"+kXY), "#key-1"},
		"uncompressed Multikey":    {multikeyVM("#key-4", pMultikeyLong), "#key-2"},
		"Multikey in white space":  {multikeyVM("#key-4", " "+pMultikey), "#key-2"},
		"upper case hex with a 0x": {hexVM("#key-4", "0x04"+kHexUpper), "#key-1"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			doc := d0()
			err := wantRefused(t, doc, func() error {
				_, err := doc.AddVerificationMethod(tc.vm, bothPurposes)
				return err
			})
			if want := `already exists: "` + keysDID + tc.holder + `"`; !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not name the holder %s", err, tc.holder)
			}
			if errors.Is(err, ErrAlreadyRevoked) {
				t.Errorf("error %q wraps ErrAlreadyRevoked", err)
			}
		})
	}

	t.Run("a form the key does not have yet", func(t *testing.T) {
		doc := d0()
		for _, vm := range []VerificationMethod{multikeyVM("#key-4", kMultikey), jsonWebKeyVM("#key-5", pJWK())} {
			if _, err := doc.AddVerificationMethod(vm, nil); err != nil {
				t.Errorf("add %s: %v", vm.Id, err)
			}
		}
	})
}

// kMultikey64 is the secp256k1 prefix and the 64 bytes x || y of K, which is no
// Multikey encoding.
const kMultikey64 = "z2YyfGMD264wjAAq5eR7hF293sQEpvwoWoZFF5ySJkc3M7ZfhDF9shYY6sCNihJNs8kFy2HApTnoDZj4WWUoan8kD3uu"

func withJWK(vm VerificationMethod, jwk map[string]any) VerificationMethod {
	vm.PublicKeyJwk = jwk

	return vm
}
