package signerkey

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
)

type docs map[string]*verificationmethod.DIDDocument

// documentResolver answers with the document under the identifier asked for,
// whatever id it has, and records what it was asked.
type documentResolver struct {
	docs  docs
	asked []string
}

func (r *documentResolver) ResolveDocument(_ context.Context, id string) (*verificationmethod.DIDDocument, error) {
	r.asked = append(r.asked, id)
	if doc := r.docs[id]; doc != nil {
		return doc, nil
	}
	return nil, verificationmethod.ErrDIDNotFound
}

// Whose key may sign for a signer, for identifiers of any scheme: the document
// of the signer must list the key for the purpose (CID 1.0 §2.3), and the
// document the key's URL names must define it for that purpose, as its
// controller (§3.3). Both documents may end the key.
func TestVerify_KeyTheSignerLists(t *testing.T) {
	own, others := newKey(t), newKey(t)
	past := time.Now().Add(-time.Hour)
	method := func(id, controller string, key *ecdsa.PrivateKey) verificationmethod.VerificationMethodEntry {
		return jwkMethod(id, controller, &key.PublicKey)
	}
	revoked := func(vm verificationmethod.VerificationMethodEntry) verificationmethod.VerificationMethodEntry {
		vm.Revoked = &past
		return vm
	}
	expired := func(vm verificationmethod.VerificationMethodEntry) verificationmethod.VerificationMethodEntry {
		vm.Expires = &past
		return vm
	}
	// document lists listed for the purpose under test, unlisted for the other.
	document := func(p Purpose, id string, listed, unlisted []string, methods ...verificationmethod.VerificationMethodEntry) *verificationmethod.DIDDocument {
		doc := &verificationmethod.DIDDocument{ID: id, VerificationMethod: methods, AssertionMethod: listed, Authentication: unlisted}
		if p == Authentication {
			doc.AssertionMethod, doc.Authentication = unlisted, listed
		}
		return doc
	}

	for _, p := range []Purpose{AssertionMethod, Authentication} {
		for _, s := range []string{"did:example:s", "https://university.example/issuers/565049"} {
			for _, b := range []string{"did:example:b", "https://b.example/7"} {
				sKey, bKey, bare := s+"#key-1", b+"#key-1", s+"/keys/1"
				one := func(id string) []string { return []string{id} }
				ref := document(p, s, one(bKey), nil)
				bDoc := document(p, b, one(bKey), nil, method(bKey, b, others))
				bOnly := func(doc *verificationmethod.DIDDocument) docs { return docs{s: ref, b: doc} }
				deactivated := *bDoc
				deactivated.DIDDocumentMetadata = map[string]interface{}{"deactivated": true}

				for _, tc := range []struct {
					name    string
					docs    docs
					kid     string
					key     *ecdsa.PrivateKey // the key that signed
					asked   int               // documents resolved
					wantErr error             // nil when it verifies
				}{
					{"own key", docs{s: document(p, s, one(sKey), nil, method(sKey, s, own))}, sKey, own, 1, nil},
					{"own key, no fragment", docs{s: document(p, s, one(bare), nil, method(bare, s, own))}, bare, own, 1, nil},
					{"referenced key", docs{s: ref, b: bDoc}, bKey, others, 2, nil},
					{"held key", docs{s: document(p, s, one(bKey), nil, method(bKey, b, others)), b: bDoc}, bKey, others, 2, nil},
					{"held with other material, its owner signs", docs{s: document(p, s, one(bKey), nil, method(bKey, b, own)), b: bDoc}, bKey, others, 2, nil},

					{"held with other material, the signer signs", docs{s: document(p, s, one(bKey), nil, method(bKey, b, own)), b: bDoc}, bKey, own, 2, errSignature},
					{"held, its owner does not list it", docs{s: document(p, s, one(bKey), nil, method(bKey, b, own)), b: document(p, b, nil, nil)}, bKey, own, 2, verificationmethod.ErrMethodNotFound},
					{"held, its owner's document cannot be had", docs{s: document(p, s, one(bKey), nil, method(bKey, b, others))}, bKey, others, 2, verificationmethod.ErrDIDNotFound},
					{"not listed", docs{s: document(p, s, one(sKey), nil, method(sKey, s, own)), b: bDoc}, bKey, others, 1, verificationmethod.ErrMethodNotFound},
					{"held but not listed", docs{s: document(p, s, nil, nil, method(bKey, b, others)), b: bDoc}, bKey, others, 1, verificationmethod.ErrMethodNotFound},
					{"listed for the other purpose", docs{s: document(p, s, nil, one(bKey)), b: bDoc}, bKey, others, 1, verificationmethod.ErrMethodNotFound},
					{"its owner lists it for the other purpose", bOnly(document(p, b, nil, one(bKey), method(bKey, b, others))), bKey, others, 2, verificationmethod.ErrMethodNotFound},
					{"its owner has only a reference", bOnly(document(p, b, one(bKey), nil)), bKey, others, 2, verificationmethod.ErrMethodNotFound},
					{"another controller at its owner", bOnly(document(p, b, one(bKey), nil, method(bKey, s, others))), bKey, others, 2, verificationmethod.ErrMethodNotFound},
					{"another id at its owner", bOnly(document(p, b, one(b+"#key-2"), nil, method(b+"#key-2", b, others))), bKey, others, 2, verificationmethod.ErrMethodNotFound},
					{"the document of another identifier", bOnly(document(p, b+"x", one(bKey), nil, method(bKey, b, others))), bKey, others, 2, verificationmethod.ErrInvalidDocument},
					{"its owner is deactivated", bOnly(&deactivated), bKey, others, 2, verificationmethod.ErrDIDNotFound},
					{"revoked by its owner", bOnly(document(p, b, one(bKey), nil, revoked(method(bKey, b, others)))), bKey, others, 2, verificationmethod.ErrKeyRevoked},
					{"expired at its owner", bOnly(document(p, b, one(bKey), nil, expired(method(bKey, b, others)))), bKey, others, 2, errText("expired")},
					{"revoked by the signer", docs{s: document(p, s, one(bKey), nil, revoked(method(bKey, b, others))), b: bDoc}, bKey, others, 2, verificationmethod.ErrKeyRevoked},
					{"expired at the signer", docs{s: document(p, s, one(bKey), nil, expired(method(bKey, b, others))), b: bDoc}, bKey, others, 2, errText("expired")},
					{"own key, another controller", docs{s: document(p, s, one(sKey), nil, method(sKey, b, own)), b: bDoc}, sKey, own, 1, verificationmethod.ErrMethodNotFound},
					{"no fragment, another controller", docs{s: document(p, s, one(bare), nil, method(bare, b, own)), b: bDoc}, bare, own, 1, verificationmethod.ErrMethodNotFound},
					{"no fragment, not listed", docs{s: document(p, s, nil, one(bare), method(bare, s, own))}, bare, own, 1, verificationmethod.ErrMethodNotFound},
					{"the signer itself as kid", docs{s: document(p, s, one(s), nil, method(s, s, own))}, s, own, 1, verificationmethod.ErrMethodNotFound},
					{"relative kid without iss", docs{s: document(p, s, one(sKey), nil, method(sKey, s, own))}, "#key-1", own, 0, jose.ErrMalformed},
				} {
					r := &documentResolver{docs: tc.docs}
					claims := map[string]interface{}{"issuer": s, "holder": s}
					err := Verify(context.Background(), r, Signed{Format: "JWT", Claims: claims, Registered: claims, Purpose: p, Kid: tc.kid},
						func(pub *ecdsa.PublicKey, _ string) error {
							if !tc.key.PublicKey.Equal(pub) {
								return errSignature
							}
							return nil
						})
					text, isText := tc.wantErr.(errText)
					if (tc.wantErr == nil) != (err == nil) || (isText && !strings.Contains(err.Error(), string(text))) || (!isText && !errors.Is(err, tc.wantErr)) {
						t.Errorf("%s, signer %s, other %s: %s: err = %v, want %v", p, s, b, tc.name, err, tc.wantErr)
					}
					if want := []string{s, b}[:tc.asked]; !slices.Equal(r.asked, want) {
						t.Errorf("%s, signer %s, other %s: %s: resolved %q, want %q", p, s, b, tc.name, r.asked, want)
					}
				}
			}
		}
	}
}

// jwkMethod is a JsonWebKey of a secp256k1 key.
func jwkMethod(id, controller string, pub *ecdsa.PublicKey) verificationmethod.VerificationMethodEntry {
	point := ethcrypto.FromECDSAPub(pub) // 0x04, x, y (SEC 1 §2.3.3)
	b64 := base64.RawURLEncoding.EncodeToString
	return verificationmethod.VerificationMethodEntry{ID: id, Controller: controller, Type: "JsonWebKey",
		PublicKeyJwk: &verificationmethod.JWK{Kty: "EC", Crv: "secp256k1", X: b64(point[1:33]), Y: b64(point[33:])}}
}

// The key of a VC-JOSE-COSE token is a JsonWebKey holding publicKeyJwk alone (§4.2); a
// VC 1.1 JWT, whose Signed has no TokenKey, takes any type. Only a
// key of a DID signer's own document, with a fragment in its id, may be another
// type: released versions signed with those.
func TestVerify_TypeOfTheKey(t *testing.T) {
	const did, web, b, webB = "did:example:s", "https://university.example/issuers/565049", "did:example:b", "https://b.example/7"
	key := newKey(t)
	hexKey := hex.EncodeToString(ethcrypto.CompressPubkey(&key.PublicKey))
	types := map[string]func(*verificationmethod.VerificationMethodEntry){
		"JsonWebKey2020":             func(vm *verificationmethod.VerificationMethodEntry) { vm.Type = "JsonWebKey2020" },
		"jsonwebkey":                 func(vm *verificationmethod.VerificationMethodEntry) { vm.Type = "jsonwebkey" },
		"no type":                    func(vm *verificationmethod.VerificationMethodEntry) { vm.Type = "" },
		"JsonWebKey with hex only":   func(vm *verificationmethod.VerificationMethodEntry) { vm.PublicKeyJwk, vm.PublicKeyHex = nil, hexKey },
		"JsonWebKey with hex beside": func(vm *verificationmethod.VerificationMethodEntry) { vm.PublicKeyHex = hexKey },
		"secp256k1 in hex": func(vm *verificationmethod.VerificationMethodEntry) {
			vm.Type, vm.PublicKeyJwk, vm.PublicKeyHex = "EcdsaSecp256k1VerificationKey2019", nil, hexKey
		},
	}
	for _, tc := range []struct {
		name, signer, kid string
		anyType           bool
	}{
		{"own key of a DID", did, did + "#key-1", true},
		{"own key of a DID, no fragment", did, did + "/keys/1", false},
		{"own key of an https signer", web, web + "#key-1", false},
		{"own key of an https signer, no fragment", web, web + "/keys/1", false},
		{"key of another DID", did, b + "#key-1", false},
		{"key of a DID, listed by an https signer", web, b + "#key-1", false},
		{"key of an https document, listed by a DID", did, webB + "#key-1", false},
		{"key of a DID whose text starts with the signer's", did, did + "2#key-1", false},
		{"presentation of no holder, kid of a DID", "", did + "#key-1", true},
		{"presentation of no holder, https kid", "", web + "#key-1", false},
	} {
		owner, _, hasFragment := strings.Cut(tc.kid, "#")
		if !hasFragment {
			owner = tc.signer
		}
		verify := func(change func(*verificationmethod.VerificationMethodEntry), tokenKey bool) error {
			vm := jwkMethod(tc.kid, owner, &key.PublicKey)
			if change != nil {
				change(&vm)
			}
			lists := []string{tc.kid}
			held := docs{tc.signer: {ID: tc.signer, Authentication: lists}}
			held[owner] = &verificationmethod.DIDDocument{ID: owner, VerificationMethod: []verificationmethod.VerificationMethodEntry{vm}, Authentication: lists}
			claims := map[string]interface{}{}
			if tc.signer != "" {
				claims["holder"] = tc.signer
			}
			return Verify(context.Background(), &documentResolver{docs: held}, Signed{Format: "JWT", Claims: claims, Registered: claims, Header: map[string]interface{}{"kid": tc.kid}, TokenKey: tokenKey, Purpose: Authentication, Kid: tc.kid},
				func(pub *ecdsa.PublicKey, _ string) error {
					if !key.PublicKey.Equal(pub) {
						return errSignature
					}
					return nil
				})
		}
		if err := verify(nil, true); err != nil {
			t.Errorf("%s, JsonWebKey: %v", tc.name, err)
		}
		for name, change := range types {
			if err := verify(change, false); err != nil {
				t.Errorf("%s, %s, VC 1.1 JWT: %v", tc.name, name, err)
			}
			if err := verify(change, true); tc.anyType && err != nil || !tc.anyType && !errors.Is(err, verificationmethod.ErrMethodNotFound) {
				t.Errorf("%s, %s: err = %v, want it to verify: %v", tc.name, name, err, tc.anyType)
			}
		}
	}
}

// The verifier's own rule for ended keys judges what both documents say, and the
// error tells which of the two refuses.
func TestVerify_AcceptKeyOnBothDocuments(t *testing.T) {
	const s, b = "did:example:s", "did:example:b"
	long := "did:example:" + strings.Repeat("s", 1000)
	key, now := newKey(t), time.Now()
	past, before := now.Add(-time.Hour), now.Add(-2*time.Hour)
	document := func(id string, revoked time.Time) *verificationmethod.DIDDocument {
		vm := jwkMethod(b+"#key-1", b, &key.PublicKey)
		vm.Revoked = &revoked
		doc := verificationmethod.NewDIDDocument(b, vm)
		doc.ID = id
		return doc
	}
	for _, tc := range []struct {
		name, s       string
		signer, owner time.Time
		want          string // "" accepts
	}{
		{"accepted at both", s, past, past, ""},
		{"refused at its owner", s, past, before, `verification method "did:example:b#key-1" was revoked at`},
		{"refused at the signer", s, before, past, `in the document of signer "did:example:s": verification method "did:example:b#key-1" was revoked at`},
		{"refused at a signer with a long name", long, before, past, `in the document of signer "` + long[:256] + `...": verification method`},
	} {
		claims := map[string]interface{}{"issuer": tc.s}
		accept := func(k didresolver.KeyInfo) bool { return k.Revoked.Equal(past) }
		err := Verify(context.Background(), &documentResolver{docs: docs{tc.s: document(tc.s, tc.signer), b: document(b, tc.owner)}}, Signed{Format: "JWT", Claims: claims, Registered: claims, Purpose: AssertionMethod, Kid: b + "#key-1", AcceptKey: accept},
			func(*ecdsa.PublicKey, string) error { return nil })
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.HasPrefix(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

// Whoever holds no key learns nothing of the signer's copy, and does not reach the
// verifier's rule: a false signature gives the error it gives on the signer's own
// key, whatever the copy says.
func TestVerify_FalseSignatureAsksNoRule(t *testing.T) {
	const s, b = "did:example:s", "did:example:b"
	past := time.Now().Add(-time.Hour)
	key := newKey(t)
	inForce := jwkMethod(b+"#key-1", b, &key.PublicKey)
	revoked, expired := inForce, inForce
	revoked.Revoked, expired.Expires = &past, &past
	claims := map[string]interface{}{"issuer": s}
	verify := func(kid string, sDoc *verificationmethod.DIDDocument) (string, int) {
		asked := 0
		accept := func(didresolver.KeyInfo) bool { asked++; return true }
		r := &documentResolver{docs: docs{s: sDoc, b: verificationmethod.NewDIDDocument(b, inForce)}}
		err := Verify(context.Background(), r, Signed{Format: "JWT", Claims: claims, Registered: claims, Purpose: AssertionMethod, Kid: kid, AcceptKey: accept},
			func(*ecdsa.PublicKey, string) error { return errSignature })
		if !errors.Is(err, errSignature) {
			t.Errorf("kid %s: err = %v, want the signature error", kid, err)
		}
		return fmt.Sprint(err), asked
	}
	want, _ := verify(s+"#key-1", verificationmethod.NewDIDDocument(s, jwkMethod(s+"#key-1", s, &key.PublicKey)))
	for name, held := range map[string]verificationmethod.VerificationMethodEntry{"in force": inForce, "revoked": revoked, "expired": expired} {
		sDoc := verificationmethod.NewDIDDocument(b, held)
		sDoc.ID = s
		if got, asked := verify(b+"#key-1", sDoc); got != want || asked != 0 {
			t.Errorf("copy %s: error %q and %d calls of the rule, want %q and none", name, got, asked, want)
		}
	}
}

// The way out an error names must work on that route: a JwtProof2020 proof takes a
// DID URL only.
func TestVerify_RelativeKidErrorNamesWhatWorks(t *testing.T) {
	claims := map[string]interface{}{"issuer": "did:example:s"}
	for own, want := range map[bool]bool{true: false, false: true} {
		err := Verify(context.Background(), &documentResolver{}, Signed{Format: "JWT", Claims: claims, Registered: claims, Purpose: AssertionMethod, Kid: "#key-1", OwnDIDKey: own},
			func(*ecdsa.PublicKey, string) error { return nil })
		if err == nil || strings.Contains(err.Error(), "another absolute URL") != want || !strings.Contains(err.Error(), "did:...#key") {
			t.Errorf("own DID key %v: %v", own, err)
		}
	}
}

var errSignature = errors.New("the signature is not by this key")

// errText is an error without a sentinel, known by a word of its text.
type errText string

func (e errText) Error() string { return string(e) }

// A JwtProof2020 proof takes a key of the signer's own document, under a DID URL,
// as the other proofs of a JSON document do.
func TestVerify_OwnDIDKey(t *testing.T) {
	const s, b, web = "did:example:s", "did:example:b", "https://s.example/1"
	key := newKey(t)
	vm := func(id, controller string) verificationmethod.VerificationMethodEntry {
		return jwkMethod(id, controller, &key.PublicKey)
	}
	held := docs{
		s:   verificationmethod.NewDIDDocument(s, vm(b+"#key-1", b), vm(s+"/keys/1", s)),
		b:   verificationmethod.NewDIDDocument(b, vm(b+"#key-1", b)),
		web: verificationmethod.NewDIDDocument(web, vm(web+"#key-1", web)),
	}
	for _, tc := range []struct{ signer, kid string }{{s, b + "#key-1"}, {s, s + "/keys/1"}, {web, web + "#key-1"}, {web, ""}} {
		for _, own := range []bool{true, false} {
			claims := map[string]interface{}{"iss": tc.signer}
			err := Verify(context.Background(), &documentResolver{docs: held}, Signed{Format: "JwtProof2020", Claims: claims, Registered: claims, Purpose: AssertionMethod, Kid: tc.kid, OwnDIDKey: own},
				func(*ecdsa.PublicKey, string) error { return nil })
			if (err != nil) != own {
				t.Errorf("signer %s, kid %q, OwnDIDKey %v: err = %v", tc.signer, tc.kid, own, err)
			}
		}
	}

	// It names the signer by a DID URL too, when the claims name none.
	header := map[string]interface{}{"kid": web + "#key-1"}
	claims := map[string]interface{}{"id": "urn:uuid:1"}
	r := &documentResolver{docs: held}
	err := Verify(context.Background(), r, Signed{Format: "JwtProof2020", Claims: claims, Registered: claims, Header: header, Purpose: Authentication, Kid: web + "#key-1", OwnDIDKey: true},
		func(*ecdsa.PublicKey, string) error { return nil })
	if !errors.Is(err, ErrNoSigner) || !strings.Contains(err.Error(), "full DID URL") || len(r.asked) != 0 {
		t.Errorf("err = %v after resolving %q, want ErrNoSigner after none", err, r.asked)
	}
}

// A relative kid with iss is judged as the same kid written in full, and so is a relative id in the document
// (DID Core §3.2.2, RFC 3986 §5): "key-1" is a path, not the fragment "#key-1".
// Two different keys whose ids are one URL give none.
func TestVerify_RelativeKidAndID(t *testing.T) {
	key, other := newKey(t), newKey(t)
	past := time.Now().Add(-time.Hour)
	for _, tc := range []struct{ s, dir string }{
		{"did:example:s", "did:example:s/"},
		{"https://university.example/issuers/565049", "https://university.example/issuers/"},
	} {
		s := tc.s
		method := func(id string, key *ecdsa.PrivateKey) verificationmethod.VerificationMethodEntry {
			return jwkMethod(id, s, &key.PublicKey)
		}
		revoked := func(vm verificationmethod.VerificationMethodEntry) verificationmethod.VerificationMethodEntry {
			vm.Revoked = &past
			return vm
		}
		b := verificationmethod.NewDIDDocument("did:example:b", jwkMethod("did:example:b#k", "did:example:b", &key.PublicKey))
		type methods = []verificationmethod.VerificationMethodEntry
		for name, c := range map[string]struct {
			kid     string
			methods methods
			listed  string
			own     bool // a JwtProof2020 proof
			want    error
		}{
			"the same spelling":                      {"key-1", methods{method("key-1", key)}, "key-1", false, nil},
			"id in full":                             {"key-1", methods{method(tc.dir+"key-1", key)}, tc.dir + "key-1", false, nil},
			"kid in full":                            {tc.dir + "key-1", methods{method("key-1", key)}, "key-1", false, nil},
			"one key twice":                          {"key-1", methods{method("key-1", key), method(tc.dir+"key-1", key)}, "key-1", false, nil},
			"key of another document":                {"did:example:b#k", nil, "did:example:b#k", false, nil},
			"id is the fragment":                     {"key-1", methods{method("#key-1", key)}, "#key-1", false, verificationmethod.ErrMethodNotFound},
			"id is the fragment in full":             {"key-1", methods{method(s+"#key-1", key)}, s + "#key-1", false, verificationmethod.ErrMethodNotFound},
			"kid is the fragment":                    {"#key-1", methods{method("key-1", key)}, "key-1", false, verificationmethod.ErrMethodNotFound},
			"encoded in another way":                 {"k%65y-1", methods{method("key-1", key)}, "key-1", false, verificationmethod.ErrMethodNotFound},
			"two keys":                               {"key-1", methods{method("key-1", key), method(tc.dir+"key-1", other)}, "key-1", false, verificationmethod.ErrInvalidDocument},
			"two keys, other order":                  {"key-1", methods{method(tc.dir+"key-1", other), method("key-1", key)}, "key-1", false, verificationmethod.ErrInvalidDocument},
			"revoked under the segment":              {"key-1", methods{revoked(method("key-1", key)), method(tc.dir+"key-1", key)}, "key-1", false, verificationmethod.ErrInvalidDocument},
			"revoked under the segment, other order": {"key-1", methods{method(tc.dir+"key-1", key), revoked(method("key-1", key))}, "key-1", false, verificationmethod.ErrInvalidDocument},
			"revoked in full":                        {"key-1", methods{method("key-1", key), revoked(method(tc.dir+"key-1", key))}, "key-1", false, verificationmethod.ErrInvalidDocument},
			"revoked in full, other order":           {"key-1", methods{revoked(method(tc.dir+"key-1", key)), method("key-1", key)}, "key-1", false, verificationmethod.ErrInvalidDocument},
			"path of two segments":                   {"a/key-1", methods{method("a/key-1", key)}, "a/key-1", false, nil},
			"dot segments":                           {"a/../key-1", methods{method("key-1", key)}, "key-1", false, nil},
			"not listed":                             {"key-1", methods{method("key-1", key)}, "", false, verificationmethod.ErrMethodNotFound},
			"another key":                            {"key-1", methods{method("key-1", other)}, "key-1", false, errSignature},
			"JwtProof2020":                           {"key-1", methods{method("key-1", key)}, "key-1", true, verificationmethod.ErrMethodNotFound},
		} {
			doc := &verificationmethod.DIDDocument{ID: s, VerificationMethod: c.methods, AssertionMethod: []string{c.listed}}
			for _, iss := range []bool{true, false} {
				claims, registered, want := map[string]interface{}{"issuer": s}, map[string]interface{}{}, c.want
				if iss {
					registered["iss"] = s
				} else if !strings.Contains(c.kid, ":") {
					want = jose.ErrMalformed // VC-JOSE-COSE §4.2
				}
				err := Verify(context.Background(), &documentResolver{docs: docs{s: doc, "did:example:b": b}}, Signed{Format: "JWT", Claims: claims, Registered: registered, Purpose: AssertionMethod, Kid: c.kid, OwnDIDKey: c.own},
					func(pub *ecdsa.PublicKey, _ string) error {
						if !pub.Equal(&key.PublicKey) {
							return errSignature
						}
						return nil
					})
				if c.own && !strings.HasPrefix(s, "did:") {
					if err == nil {
						t.Errorf("%s, %s, iss %v: accepted", s, name, iss)
					}
					continue
				}
				if want == nil && err != nil || want != nil && !errors.Is(err, want) {
					t.Errorf("%s, %s, iss %v: err = %v, want %v", s, name, iss, err, want)
				}
			}
		}
	}
}

// An entry that says a key is revoked says it of the key its id names, however each of the two is written
// (RFC 3986 §5.2, DID Core 1.0 §3.2.2), and one of another id says nothing of it.
func TestVerify_RevokedInAnySpelling(t *testing.T) {
	key := newKey(t)
	for _, tc := range []struct {
		signer    string
		same, not []string // spellings of one key, and of others
	}{
		{"did:example:s", []string{"did:example:s#k", "#k", "//example:s#k"}, []string{"#K", "k", "#%6B", "//example:sk#k", "did:example:s/#k"}},
		{"did:example:s", []string{"did:example:s/k", "k", "./k", "/k", "../k", "a/../k", "did:example:s/./k", "//example:s/k"}, []string{"#k", "k/", "a/k", "%6B", "./K"}},
		{"https://h.example/a/1", []string{"https://h.example/a/1#k", "#k", "1#k", "./1#k", "/a/1#k", "../a/1#k", "//h.example/a/1#k"}, []string{"/1#k", "1/#k", "../1#k", "k"}},
		{"https://h.example/a/1", []string{"https://h.example/k", "../k", "/k", "../../k"}, []string{"k", "./k", "/a/k"}},
		// The id of the document has dot segments, or no authority under its path.
		{"https://h.example/a/../b", []string{"https://h.example/a/../b#k", "#k", "https://h.example/b#k", "b#k", "/b#k"}, []string{"a#k", "https://h.example/a/b#k"}},
		{"ex:a/b", []string{"ex:a/b#k", "#k", "b#k", "ex:a/./b#k"}, []string{"a/b#k", "/a/b#k", "ex://a/b#k"}},
		{"ex:a/../b", []string{"ex:a/../b#k", "#k", "ex:/b#k", "/b#k"}, []string{"ex:b#k", "a/b#k"}},
		{"urn:a", []string{"urn:a#k", "#k", "a#k", "./a#k"}, []string{"/a#k", "k"}},
	} {
		jwk := jwkMethod("", tc.signer, &key.PublicKey).PublicKeyJwk
		verify := func(kid, listed, revoked string) error {
			entry := func(id, more string) string {
				return fmt.Sprintf(`{"id":%q,"type":"JsonWebKey","controller":%q,"publicKeyJwk":{"kty":"EC","crv":"secp256k1","x":%q,"y":%q}%s}`, id, tc.signer, jwk.X, jwk.Y, more)
			}
			doc := new(verificationmethod.DIDDocument)
			if err := json.Unmarshal([]byte(fmt.Sprintf(`{"id":%q,"verificationMethod":[%s],"assertionMethod":[%q],"keyAgreement":[%s]}`,
				tc.signer, entry(listed, ""), listed, entry(revoked, `,"revoked":"2020-01-01T00:00:00Z"`))), doc); err != nil {
				t.Fatal(err)
			}
			claims := map[string]interface{}{"iss": tc.signer, "issuer": tc.signer}
			return Verify(context.Background(), &documentResolver{docs: docs{tc.signer: doc}}, Signed{Format: "JWT", Claims: claims, Registered: claims, Purpose: AssertionMethod, Kid: kid},
				func(pub *ecdsa.PublicKey, _ string) error {
					if !pub.Equal(&key.PublicKey) {
						return errSignature
					}
					return nil
				})
		}
		for _, listed := range tc.same {
			for _, revoked := range tc.same {
				if err := verify(tc.same[0], listed, revoked); !errors.Is(err, verificationmethod.ErrKeyRevoked) {
					t.Errorf("signer %s, kid %q listed as %q, revoked as %q: err = %v, want ErrKeyRevoked", tc.signer, tc.same[0], listed, revoked, err)
				}
			}
			for _, other := range tc.not {
				if err := verify(tc.same[0], listed, other); err != nil {
					t.Errorf("signer %s, kid %q listed as %q, %q revoked: err = %v, want nil", tc.signer, tc.same[0], listed, other, err)
				}
			}
		}
	}
}
