package did

import (
	"strings"
	"testing"
)

// A value from an argument or a document reaches an error cut and escaped,
// since callers log these errors.
func TestErrors_BoundTheValuesTheyPrint(t *testing.T) {
	long := "a\n" + strings.Repeat("b", 1<<20)
	jwkWith := func(name string) *DIDDocument {
		doc := d0()
		doc.VerificationMethod[2].PublicKeyJwk[name] = long
		return doc
	}
	add := func(doc *DIDDocument, vm VerificationMethod) error {
		_, err := doc.AddVerificationMethod(vm, nil)
		return err
	}
	rotate := func(doc *DIDDocument, kid string) error {
		_, err := doc.RotateVerificationMethod(kid, VerificationMethod{PublicKeyHex: otherHex}, "", t2)
		return err
	}
	// An id that Validate lets through to the check the case names.
	longURL := "#" + strings.Repeat("b", 1<<20)
	longType := hexVM("#key-9", otherHex)
	longType.Type = long
	longID := docWith(hexVM(long, kHex))
	revokedLongID := docWith(revoked(hexVM(long, kHex), "superseded", t1))
	badRef := d0()
	badRef.Authentication = []string{long}
	twoLongJWK := docWith(jsonWebKeyVM(longURL, kJWK()), jsonWebKeyVM(longURL+"c", kJWK()))

	cases := map[string]func() error{
		"Validate: kty":            func() error { return jwkWith("kty").Validate() },
		"Validate: crv":            func() error { return jwkWith("crv").Validate() },
		"Validate: alg":            func() error { return jwkWith("alg").Validate() },
		"Validate: x":              func() error { return jwkWith("x").Validate() },
		"Validate: d":              func() error { return jwkWith("d").Validate() },
		"Validate: member name":    func() error { return jwkWith(long).Validate() },
		"Validate: type":           func() error { return docWith(longType).Validate() },
		"Validate: id and its key": func() error { return docWith(hexVM(longURL, "")).Validate() },
		"Validate: id twice":       func() error { return docWith(hexVM(longURL, kHex), hexVM(longURL, otherHex)).Validate() },
		"Validate: id no URL":      func() error { return longID.Validate() },
		"Validate: reference":      func() error { return badRef.Validate() },
		"Validate: ids of one key": func() error { return twoLongJWK.Validate() },
		"PublicKeyJwk: crv":        func() error { _, err := PublicKeyJwk(long, kX, kY); return err },
		"PublicKeyJwk: x":          func() error { _, err := PublicKeyJwk("secp256k1", long, kY); return err },
		"add: id no URL":           func() error { return add(d0(), hexVM(long, otherHex)) },
		"add: type":                func() error { return add(d0(), longType) },
		"add: id held":             func() error { return add(longID, hexVM(long, otherHex)) },
		"add: holder of the key":   func() error { return add(longID, hexVM("#key-2", kHex)) },
		"add: revoked holder":      func() error { return add(revokedLongID, jsonWebKeyVM("#key-2", kJWK())) },
		"add: revoked form":        func() error { return add(longID, revoked(jsonWebKeyVM("#key-2", kJWK()), "superseded", t1)) },
		"add: purpose": func() error {
			_, err := d0().AddVerificationMethod(hexVM("#key-9", otherHex), []VerificationPurpose{VerificationPurpose(long)})
			return err
		},
		"revoke: kid": func() error { return d0().RevokeVerificationMethod(long, "superseded", t1) },
		"revoke: id":  func() error { return revokedLongID.RevokeVerificationMethod(long, "superseded", t1) },
		"revoke: reason held": func() error {
			return docWith(revoked(hexVM("#key-1", kHex), long, t1)).RevokeVerificationMethod("#key-1", "superseded", t2)
		},
		"rotate: kid":             func() error { return rotate(d0(), long) },
		"rotate: revoked id":      func() error { return rotate(revokedLongID, keysDID+long) },
		"rotate: to the same key": func() error { return rotate(docWith(hexVM(long, otherHex)), keysDID+long) },
		"grant: kid":              func() error { return d0().AddVerificationMethodPurposes(long, bothPurposes) },
		"grant: revoked id":       func() error { return revokedLongID.AddVerificationMethodPurposes(keysDID+long, bothPurposes) },
		"grant: purpose": func() error {
			return d0().AddVerificationMethodPurposes("#key-1", []VerificationPurpose{VerificationPurpose(long)})
		},
		"remove: kid": func() error { return d0().RemoveVerificationMethodPurposes(long, bothPurposes) },
		"remove: purpose": func() error {
			return d0().RemoveVerificationMethodPurposes("#key-1", []VerificationPurpose{VerificationPurpose(long)})
		},
		"remove: last method": func() error {
			return docWith(hexVM(long, kHex)).RemoveVerificationMethodPurposes(keysDID+long, bothPurposes)
		},
		"NewVerificationMethods": func() error {
			_, _, _, err := NewVerificationMethods(NewSpec(hexVM(long, kHex), VerificationPurpose(long)))
			return err
		},
		"NewSecp256k1JsonWebKeyVM": func() error { _, err := NewSecp256k1JsonWebKeyVM(long, "#key-3", long); return err },
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			err := call()
			if err == nil {
				t.Fatal("no error")
			}
			if text := err.Error(); len(text) >= 1024 || strings.ContainsAny(text, "\r\n") {
				t.Errorf("error of %d bytes, or with a line break: %.200q", len(text), text)
			}
		})
	}

	t.Run("a 70-byte id is whole", func(t *testing.T) {
		id := keysDID + "#a-method-id"
		if len(id) != 70 {
			t.Fatalf("the id has %d bytes", len(id))
		}
		if err := d0().RevokeVerificationMethod(id, "superseded", t1); err == nil || !strings.Contains(err.Error(), id) {
			t.Errorf("error %v does not hold the whole id", err)
		}
	})
}
