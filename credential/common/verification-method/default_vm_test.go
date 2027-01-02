package verificationmethod

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/mr-tron/base58"
)

const defDID = "did:example:default"

// fixedKey returns the key of scalar n on curve.
func fixedKey(curve elliptic.Curve, n int64) *ecdsa.PublicKey {
	x, y := curve.ScalarBaseMult(big.NewInt(n).Bytes())
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
}

var (
	keyK, keyK2 = fixedKey(crypto.S256(), 7), fixedKey(crypto.S256(), 11)
	keyP, keyP2 = fixedKey(elliptic.P256(), 7), fixedKey(elliptic.P256(), 11)
)

// vmMod changes one method of a test document.
type vmMod func(*VerificationMethodEntry)

func method(id, typ string, mods []vmMod) VerificationMethodEntry {
	vm := VerificationMethodEntry{ID: defDID + id, Type: typ, Controller: defDID}
	for _, mod := range mods {
		mod(&vm)
	}
	return vm
}

func hexVM(id string, pub *ecdsa.PublicKey, mods ...vmMod) VerificationMethodEntry {
	return method(id, "EcdsaSecp256k1VerificationKey2019", append([]vmMod{func(vm *VerificationMethodEntry) {
		vm.PublicKeyHex = hex.EncodeToString(crypto.CompressPubkey(pub))
	}}, mods...))
}

func jwkOf(pub *ecdsa.PublicKey) *JWK {
	crv := pub.Curve.Params().Name
	if pub.Curve == crypto.S256() {
		crv = "secp256k1" // go-ethereum names it "" when built with cgo
	}
	size := (pub.Curve.Params().BitSize + 7) / 8
	return &JWK{
		Kty: "EC", Crv: crv,
		X: base64.RawURLEncoding.EncodeToString(pub.X.FillBytes(make([]byte, size))),
		Y: base64.RawURLEncoding.EncodeToString(pub.Y.FillBytes(make([]byte, size))),
	}
}

func jwkVM(id string, pub *ecdsa.PublicKey, mods ...vmMod) VerificationMethodEntry {
	return method(id, "JsonWebKey", append([]vmMod{func(vm *VerificationMethodEntry) { vm.PublicKeyJwk = jwkOf(pub) }}, mods...))
}

// multikeyVM writes key after its two-byte multicodec prefix.
func multikeyVM(id string, prefix [2]byte, key []byte, mods ...vmMod) VerificationMethodEntry {
	return method(id, "Multikey", append([]vmMod{func(vm *VerificationMethodEntry) {
		vm.PublicKeyMultibase = "z" + base58.Encode(append(prefix[:], key...))
	}}, mods...))
}

func p256VM(id string, pub *ecdsa.PublicKey, mods ...vmMod) VerificationMethodEntry {
	return multikeyVM(id, [2]byte{0x80, 0x24}, elliptic.MarshalCompressed(pub.Curve, pub.X, pub.Y), mods...)
}

func ed25519VM(id string) VerificationMethodEntry {
	pub := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	return multikeyVM(id, [2]byte{0xed, 0x01}, pub)
}

func rsaVM(id string) VerificationMethodEntry {
	return method(id, "JsonWebKey", []vmMod{func(vm *VerificationMethodEntry) {
		n := new(big.Int).SetBit(big.NewInt(1), 2047, 1)
		vm.PublicKeyJwk = &JWK{Kty: "RSA", N: base64.RawURLEncoding.EncodeToString(n.Bytes()), E: "AQAB"}
	}})
}

func revoked(at time.Duration, reason string) vmMod {
	return func(vm *VerificationMethodEntry) {
		t := time.Now().Add(at)
		vm.Revoked, vm.RevocationReason = &t, reason
	}
}

func expired(vm *VerificationMethodEntry) {
	t := time.Now().Add(-time.Hour)
	vm.Expires = &t
}

func foreign(vm *VerificationMethodEntry) { vm.Controller = "did:example:other" }

// both lists vms for both purposes, by reference.
func both(vms ...VerificationMethodEntry) *DIDDocument {
	doc := &DIDDocument{ID: defDID, VerificationMethod: vms}
	for _, vm := range vms {
		doc.Authentication = append(doc.Authentication, vm.ID)
		doc.AssertionMethod = append(doc.AssertionMethod, vm.ID)
	}
	return doc
}

// without drops id from the assertionMethod list, and from authentication when
// all is set.
func without(doc *DIDDocument, id string, all bool) *DIDDocument {
	drop := func(list []string) (kept []string) {
		for _, entry := range list {
			if entry != defDID+id {
				kept = append(kept, entry)
			}
		}
		return kept
	}
	doc.AssertionMethod = drop(doc.AssertionMethod)
	if all {
		doc.Authentication = drop(doc.Authentication)
	}
	return doc
}

// embedding returns doc read back with vm written inside the purpose
// relationship in place of the reference to its id.
func embedding(t *testing.T, doc *DIDDocument, purpose string, vm VerificationMethodEntry) *DIDDocument {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}
	list := []any{vm}
	for _, id := range doc.relationship(purpose) {
		if id != vm.ID {
			list = append(list, id)
		}
	}
	members[purpose] = list
	if raw, err = json.Marshal(members); err != nil {
		t.Fatal(err)
	}
	out := &DIDDocument{}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatal(err)
	}
	return out
}

// relative writes every id and reference of doc as a fragment.
func relative(doc *DIDDocument) *DIDDocument {
	cut := func(s string) string { return strings.TrimPrefix(s, defDID) }
	for i := range doc.VerificationMethod {
		doc.VerificationMethod[i].ID = cut(doc.VerificationMethod[i].ID)
	}
	for _, list := range [][]string{doc.Authentication, doc.AssertionMethod} {
		for i := range list {
			list[i] = cut(list[i])
		}
	}
	return doc
}

// reverse turns the lists of doc around.
func reverse(t *testing.T, doc *DIDDocument) *DIDDocument {
	t.Helper()
	out := *doc
	if doc.asRead == nil {
		out.VerificationMethod = flip(doc.VerificationMethod)
		out.Authentication, out.AssertionMethod = flip(doc.Authentication), flip(doc.AssertionMethod)
		return &out
	}
	raw, err := json.Marshal(doc) // it embeds a method, so its JSON is what can be edited
	var members map[string]any
	if err = errors.Join(err, json.Unmarshal(raw, &members)); err == nil {
		for _, name := range []string{"verificationMethod", "authentication", "assertionMethod"} {
			list, _ := members[name].([]any)
			members[name] = flip(list)
		}
		raw, err = json.Marshal(members)
	}
	if err = errors.Join(err, json.Unmarshal(raw, &out)); err != nil {
		t.Fatal(err)
	}
	return &out
}

func flip[T any](in []T) []T {
	out := make([]T, len(in))
	for i, v := range in {
		out[len(in)-1-i] = v
	}
	return out
}

// d0 is #key-1 K hex, #key-2 P Multikey, #key-3 K JWK, then more.
func d0(more ...VerificationMethodEntry) *DIDDocument {
	return both(append([]VerificationMethodEntry{hexVM("#key-1", keyK), p256VM("#key-2", keyP), jwkVM("#key-3", keyK)}, more...)...)
}

// d0With is d0 with mods applied to the method #key-n.
func d0With(n int, mods ...vmMod) *DIDDocument {
	doc := d0()
	for _, mod := range mods {
		mod(&doc.VerificationMethod[n-1])
	}
	return doc
}

func TestDefaultSigningVM(t *testing.T) {
	const hour = time.Hour
	compromised := revoked(-hour, ReasonKeyCompromise)
	superseded := revoked(-hour, ReasonSuperseded)

	offCurve := jwkVM("#key-9", keyK)
	offCurve.PublicKeyJwk.Y = offCurve.PublicKeyJwk.X
	badHex := hexVM("#key-9", keyK)
	badHex.PublicKeyHex = "zz"
	p384 := fixedKey(elliptic.P384(), 7)
	twoKeys := hexVM("#key-4", keyK)
	twoKeys.Type, twoKeys.PublicKeyJwk = "JsonWebKey", jwkOf(keyP2)
	uncompressed := hexVM("#key-1", keyK)
	uncompressed.PublicKeyHex = hex.EncodeToString(crypto.FromECDSAPub(keyK))
	jwk2020 := jwkVM("#key-3", keyK)
	jwk2020.Type = "JsonWebKey2020"

	for name, tc := range map[string]struct {
		doc         *DIDDocument
		jose, other string
	}{
		"D0":                           {d0(), "#key-3", "#key-2"},
		"no JsonWebKey":                {both(hexVM("#key-1", keyK), p256VM("#key-2", keyP)), "#key-2", "#key-2"},
		"new key as a JsonWebKey":      {d0(jwkVM("#key-4", keyP2)), "#key-4", "#key-4"},
		"new key as hex":               {d0(hexVM("#key-4", keyK2)), "#key-3", "#key-4"},
		"index 10 is after 9":          {both(hexVM("#key-9", keyK), hexVM("#key-10", keyK2)), "#key-10", "#key-10"},
		"JsonWebKey revoked":           {d0With(3, superseded), "#key-2", "#key-2"},
		"JsonWebKey expired":           {d0With(3, expired), "#key-2", "#key-2"},
		"hex form retired":             {d0With(1, superseded), "#key-3", "#key-3"},
		"hex form expired":             {d0With(1, expired), "#key-3", "#key-3"},
		"hex form lost":                {d0With(1, compromised), "#key-2", "#key-2"},
		"hex form revoked, no reason":  {d0With(1, revoked(-hour, "")), "#key-2", "#key-2"},
		"hex form revoked later":       {d0With(1, revoked(hour, "")), "#key-2", "#key-2"},
		"hex form lost, in no purpose": {without(d0With(1, compromised), "#key-1", true), "#key-2", "#key-2"},
		"only the JsonWebKey left": {both(hexVM("#key-1", keyK, superseded), p256VM("#key-2", keyP, superseded),
			jwkVM("#key-3", keyK)), "#key-3", "#key-3"},
		"lost key is the only one": {both(hexVM("#key-1", keyK, compromised), jwkVM("#key-3", keyK)), "#key-3", "#key-3"},
		"lost key after a JsonWebKey that is not lost": {both(hexVM("#key-1", keyK, compromised),
			p256VM("#key-2", keyP, superseded), jwkVM("#key-3", keyP), jwkVM("#key-4", keyK)), "#key-3", "#key-3"},
		"JsonWebKey lost, hex form left": {both(p256VM("#key-1", keyP), hexVM("#key-2", keyK),
			jwkVM("#key-3", keyK, compromised)), "#key-1", "#key-1"},
		"lost copy embedded for the other purpose": {embedding(t, d0With(1, superseded),
			"authentication", hexVM("#key-9", keyK, compromised)), "#key-2", "#key-2"},
		"latest is Ed25519":           {both(jwkVM("#key-3", keyK), ed25519VM("#key-9")), "#key-3", "#key-3"},
		"latest is P-384":             {both(jwkVM("#key-3", keyK), multikeyVM("#key-9", [2]byte{0x81, 0x24}, elliptic.MarshalCompressed(p384.Curve, p384.X, p384.Y))), "#key-3", "#key-3"},
		"latest is a P-384 JWK":       {both(jwkVM("#key-3", keyK), jwkVM("#key-9", p384)), "#key-3", "#key-3"},
		"latest is broken hex":        {both(jwkVM("#key-3", keyK), badHex), "#key-3", "#key-3"},
		"latest is RSA":               {both(jwkVM("#key-3", keyK), rsaVM("#key-9")), "#key-3", "#key-3"},
		"latest is off the curve":     {both(jwkVM("#key-3", keyK), offCurve), "#key-3", "#key-3"},
		"latest has a foreign DID":    {d0(jwkVM("#key-4", keyP2, foreign)), "#key-3", "#key-2"},
		"latest holds two keys":       {d0(twoKeys), "#key-3", "#key-2"},
		"hex form has a foreign DID":  {d0With(1, foreign), "#key-3", "#key-3"},
		"hex form of another purpose": {without(d0(), "#key-1", false), "#key-3", "#key-3"},
		"JsonWebKey2020 is no repeat": {both(hexVM("#key-1", keyK), p256VM("#key-2", keyP), jwk2020), "#key-3", "#key-3"},
		"both keys repeated":          {both(uncompressed, p256VM("#key-2", keyP), jwkVM("#key-3", keyK), jwkVM("#key-4", keyP)), "#key-4", "#key-2"},
		"embedded method replaces":    {embedding(t, d0(), "assertionMethod", hexVM("#key-1", keyK2)), "#key-3", "#key-3"},
		"embedded method is lost":     {embedding(t, d0(), "assertionMethod", hexVM("#key-9", keyK, compromised)), "#key-2", "#key-2"},
		"embedded copy of a lost method": {embedding(t, both(p256VM("#key-1", keyP),
			hexVM("#key-2", keyK, compromised)), "assertionMethod", hexVM("#key-2", keyK)), "#key-1", "#key-1"},
		"replaced key left active as a JsonWebKey": {both(hexVM("#key-1", keyK, superseded), jwkVM("#key-2", keyK),
			hexVM("#key-3", keyK2)), "#key-2", "#key-3"},
		"every form of the last key is reported lost": {both(hexVM("#key-1", keyK), jwkVM("#key-2", keyK),
			hexVM("#key-3", keyK, compromised)), "#key-1", "#key-1"},
		"other ids, the larger one": {both(hexVM("#auth", keyK), p256VM("#sign", keyP)), "#sign", "#sign"},
		"relative ids":              {relative(d0()), "#key-3", "#key-2"},
		"nothing can sign":          {both(ed25519VM("#key-1"), ed25519VM("#key-2")), "#key-2", "#key-2"},
		"one negative id listed": {without(both(hexVM("#key--5", keyK), hexVM("#auth", keyK2)), "#auth", true),
			"#key--5", "#key--5"},
		"negative id is below the others": {both(hexVM("#key--5", keyK), hexVM("#auth", keyK2)), "#auth", "#auth"},
	} {
		t.Run(name, func(t *testing.T) {
			for order, doc := range map[string]*DIDDocument{"as written": tc.doc, "reversed": reverse(t, tc.doc)} {
				vm, err := SelectDefaultJOSESigningVM(doc, "assertionMethod")
				if err != nil || vm.ID != defDID+tc.jose {
					t.Errorf("JOSE, %s: got %v, %v, want %s", order, vm, err, tc.jose)
				}
				vm, err = SelectDefaultSigningVM(doc, "assertionMethod")
				if err != nil || vm.ID != defDID+tc.other {
					t.Errorf("other formats, %s: got %v, %v, want %s", order, vm, err, tc.other)
				}
			}
		})
	}
}

// The four functions that pick a listed method without asking whether the SDK
// can sign with it apply the same preference.
func TestLatestActiveVMPreference(t *testing.T) {
	twoKeys := jwkVM("#key-4", keyK)
	twoKeys.PublicKeyHex = hexVM("#key-4", keyK).PublicKeyHex
	for name, tc := range map[string]struct {
		doc            *DIDDocument
		purpose, byKey string // by purpose or empty kid; by kind secp256k1
	}{
		"D0":                              {d0(), "#key-2", "#key-1"},
		"no JsonWebKey":                   {both(hexVM("#key-1", keyK), p256VM("#key-2", keyP)), "#key-2", "#key-1"},
		"hex form has a foreign DID":      {d0With(1, foreign), "#key-3", "#key-3"},
		"hex form lost":                   {d0With(1, revoked(-time.Hour, ReasonKeyCompromise)), "#key-2", "#key-3"},
		"two keys are no JsonWebKey":      {both(hexVM("#key-1", keyK), twoKeys), "#key-4", "#key-4"},
		"one negative id listed":          {without(both(hexVM("#key--5", keyK), hexVM("#auth", keyK2)), "#auth", true), "#key--5", "#key--5"},
		"negative id is below the others": {both(hexVM("#key--5", keyK), hexVM("#auth", keyK2)), "#auth", "#auth"},
		"an RSA key stays selectable":     {d0(rsaVM("#key-9")), "#key-9", "#key-1"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, doc := range []*DIDDocument{tc.doc, reverse(t, tc.doc)} {
				check := func(what, want string, vm *VerificationMethodEntry, err error) {
					t.Helper()
					if err != nil || vm.ID != defDID+want {
						t.Errorf("%s: got %v, %v, want %s", what, vm, err, want)
					}
				}
				vm, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod")
				check("by purpose", tc.purpose, vm, err)
				vm, err = SelectVMForPurpose(doc, "assertionMethod", "")
				check("empty kid", tc.purpose, vm, err)
				vm, err = SelectLatestActiveVMForKey(doc, "assertionMethod", KeySecp256k1)
				check("by kind", tc.byKey, vm, err)
				url, err := ResolveVerificationMethodURLForKey(context.Background(), defDID, "assertionMethod", KeySecp256k1, NewStaticResolver(doc))
				if err != nil || url != defDID+tc.byKey {
					t.Errorf("URL by kind: got %q, %v, want %s", url, err, tc.byKey)
				}
			}
		})
	}

	if vm, err := SelectLatestActiveVMForKey(d0(rsaVM("#key-9")), "assertionMethod", KeyRSA); err != nil || vm.ID != defDID+"#key-9" {
		t.Errorf("RSA: got %v, %v, want #key-9", vm, err)
	}
	if _, err := SelectLatestActiveVMForKey(d0(), "assertionMethod", KeyRSA); !errors.Is(err, ErrMethodNotFound) {
		t.Errorf("RSA on D0: got %v, want ErrMethodNotFound", err)
	}
}

func TestDefaultSigningVMRefusals(t *testing.T) {
	lost := func(vm *VerificationMethodEntry) { vm.RevocationReason = ReasonKeyCompromise }
	for name, choose := range map[string]func(*DIDDocument, string) (*VerificationMethodEntry, error){
		"JOSE": SelectDefaultJOSESigningVM, "other formats": SelectDefaultSigningVM,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := choose(both(hexVM("#key-1", keyK, lost), p256VM("#key-2", keyP, lost), jwkVM("#key-3", keyK, lost)), "assertionMethod")
			if !errors.Is(err, ErrKeyRevoked) || !strings.Contains(err.Error(), "no active") {
				t.Errorf("every method lost: got %v", err)
			}
			_, err = choose(both(hexVM("#key-1", keyK, lost)), "assertionMethod")
			if !errors.Is(err, ErrKeyRevoked) || strings.Contains(err.Error(), "no active") {
				t.Errorf("the only method lost: got %v", err)
			}
			// The purpose is the Resolve functions' check for a single method.
			vm, err := choose(without(both(hexVM("#key-1", keyK)), "#key-1", true), "assertionMethod")
			if err != nil || vm.ID != defDID+"#key-1" {
				t.Errorf("the only method, not listed: got %v, %v", vm, err)
			}
			none := d0()
			none.AssertionMethod = nil
			if _, err = choose(none, "assertionMethod"); !errors.Is(err, ErrMethodNotFound) {
				t.Errorf("no method listed: got %v", err)
			}
			if _, err = choose(nil, "assertionMethod"); err == nil {
				t.Error("nil document: no error")
			}
		})
	}
}

// The choice does not depend on the order of any list of the document.
func TestDefaultSigningVMIgnoresListOrder(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	mods := []vmMod{func(*VerificationMethodEntry) {}, func(*VerificationMethodEntry) {}, foreign, expired,
		revoked(-time.Hour, ReasonSuperseded), revoked(-time.Hour, ReasonKeyCompromise), revoked(time.Hour, "")}
	ids := []string{"#key-1", "#key-2", "#key-3", "#key-4", "#key-12", "#auth", "#key--5"}
	pick := func(doc *DIDDocument) (out [3]string) {
		for i, choose := range []func(*DIDDocument, string) (*VerificationMethodEntry, error){
			SelectDefaultSigningVM, SelectDefaultJOSESigningVM, SelectLatestActiveVMForPurpose,
		} {
			if vm, err := choose(doc, "assertionMethod"); err != nil {
				out[i] = err.Error()
			} else {
				out[i] = vm.ID
			}
		}
		return out
	}
	for range 3000 {
		var vms []VerificationMethodEntry
		for _, id := range ids[:2+r.Intn(len(ids)-1)] {
			mod := mods[r.Intn(len(mods))]
			vms = append(vms, []VerificationMethodEntry{
				hexVM(id, keyK, mod), jwkVM(id, keyK, mod), jwkVM(id, keyP, mod), p256VM(id, keyP, mod),
			}[r.Intn(4)])
		}
		doc := both(vms...)
		want := pick(doc)
		r.Shuffle(len(vms), func(i, j int) { vms[i], vms[j] = vms[j], vms[i] })
		r.Shuffle(len(doc.AssertionMethod), func(i, j int) {
			doc.AssertionMethod[i], doc.AssertionMethod[j] = doc.AssertionMethod[j], doc.AssertionMethod[i]
		})
		if got := pick(doc); got != want {
			t.Fatalf("got %v, want %v for %+v", got, want, doc)
		}
	}
}
