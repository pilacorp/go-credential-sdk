package signerkey

import (
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didmemo"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

// What is settled for one signature serves the next of the same verification, whether its kid is the same, another
// spelling of it, or missing; a route with other rules for a key does not get the answer of this one. The entries of
// the document are rewritten after the first signature, so whoever reads them again finds the key revoked.
func TestVerify_SettlesAKeyOncePerVerification(t *testing.T) {
	const did = "did:example:s/a"
	key, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := hex.EncodeToString(ethcrypto.CompressPubkey(&key.PublicKey))
	method := verificationmethod.NewSecp256k1VM(did, "key-1", pub)
	revoked := time.Now().Add(-time.Hour)
	ended := method
	ended.ID, ended.Revoked, ended.RevocationReason = "#key-1", &revoked, "superseded"

	for name, kids := range map[string][]string{
		"the same kid":  {did + "#key-1", did + "#key-1"},
		"two spellings": {did + "#key-1", "#key-1"},
		"no kid":        {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			doc := verificationmethod.NewDIDDocument(did, method, verificationmethod.NewSecp256k1VM(did, "unused", pub))
			doc.VerificationMethod = append(doc.VerificationMethod, ended)
			asked, first := 0, 0
			accept := func(didresolver.KeyInfo) bool { asked++; return true }
			resolver := didmemo.New(verificationmethod.NewStaticResolver(doc))
			for _, kid := range kids {
				claims := map[string]interface{}{"iss": did, "issuer": did}
				signed := Signed{Format: "JWT", Claims: claims, Registered: claims, Header: map[string]interface{}{}, Kid: kid, Purpose: AssertionMethod, AcceptKey: accept}
				if kid != "" {
					signed.Header["kid"] = kid
				}
				if err := Verify(context.Background(), resolver, signed, func(got *ecdsa.PublicKey, _ string) error {
					if !got.Equal(&key.PublicKey) {
						return errors.New("signature does not verify")
					}
					return nil
				}); err != nil {
					t.Fatalf("kid %q: %v", kid, err)
				}
				if first == 0 {
					first = asked
				}
				doc.VerificationMethod[1].ID, doc.VerificationMethod[1].Revoked = did+"#key-1", &revoked
			}
			if first == 0 || asked != first {
				t.Errorf("the accept rule was asked %d times by the first signature and %d by the second, want some and 0", first, asked-first)
			}
		})
	}
}

// A kid that names another document is answered by that one, also after a key with the same URL was settled.
func TestVerify_AnotherSpellingOfTheDocument(t *testing.T) {
	const did, kid = "did:example:s/a", "did:example:s/x/../a#key-1"
	key, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	doc := verificationmethod.NewDIDDocument(did, verificationmethod.NewSecp256k1VM(did, "key-1", hex.EncodeToString(ethcrypto.CompressPubkey(&key.PublicKey))))
	resolver := didmemo.New(verificationmethod.NewStaticResolver(doc))
	verify := func(resolver verificationmethod.ResolverProvider, kid string) error {
		claims := map[string]interface{}{"iss": did, "issuer": did}
		return Verify(context.Background(), resolver, Signed{Format: "JWT", Claims: claims, Registered: claims, Header: map[string]interface{}{"kid": kid}, Kid: kid, Purpose: AssertionMethod},
			func(*ecdsa.PublicKey, string) error { return nil })
	}
	alone := verify(didmemo.New(verificationmethod.NewStaticResolver(doc)), kid)
	if err := verify(resolver, did+"#key-1"); err != nil {
		t.Fatal(err)
	}
	if after := verify(resolver, kid); alone == nil || after == nil || after.Error() != alone.Error() {
		t.Errorf("alone: %v\nafter: %v, want one refusal", alone, after)
	}
}

// The Data Integrity routes ask for the method alone, and get what was settled for it before.
func TestMethodKey_SettledOncePerVerification(t *testing.T) {
	const did = "did:example:s"
	revoked := time.Now().Add(-time.Hour)
	method := verificationmethod.NewSecp256k1VM(did, "k", "02")
	method.Revoked, method.RevocationReason = &revoked, "superseded"
	doc := verificationmethod.NewDIDDocument(did, method)
	asked, first := 0, 0
	accept := func(didresolver.KeyInfo) bool { asked++; return true }
	resolver := didmemo.New(verificationmethod.NewStaticResolver(doc))
	for _, url := range []string{did + "#k", "#k"} {
		key := MethodKey(resolver, doc, did, "assertionMethod", url, accept)
		if key.Err != nil || key.Allowed() != nil {
			t.Fatalf("%s: %v", url, key.Err)
		}
		if first == 0 {
			first = asked
		}
	}
	if first == 0 || asked != first {
		t.Errorf("the accept rule was asked %d times by the first proof and %d by the second, want some and 0", first, asked-first)
	}
}

// JwtProof2020 takes only a key whose id is a URL of the signer's DID, and a JWT any one its document lists: in one
// presentation neither answer is given to the other, whichever comes first. So with a VC 1.1 JWT, which takes a key of
// any type, and a vc+jwt.
func TestVerify_RoutesKeepTheirOwnRules(t *testing.T) {
	const did, other, urn = "did:example:s", "did:example:b", "urn:example:key"
	key, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := hex.EncodeToString(ethcrypto.CompressPubkey(&key.PublicKey))
	theirs, named := jwkMethod(other+"#k", other, &key.PublicKey), jwkMethod(urn, did, &key.PublicKey)
	doc := verificationmethod.NewDIDDocument(did, verificationmethod.NewSecp256k1VM(did, "k", pub), named)
	doc.AssertionMethod = append(doc.AssertionMethod, other+"#k")
	claims := map[string]interface{}{"iss": did, "issuer": did, "vc": map[string]interface{}{"issuer": did}}
	for _, kid := range []string{other + "#k", urn} {
		jwt := Signed{Format: "JWT", Claims: claims, Registered: claims, Header: map[string]interface{}{"kid": kid}, Kid: kid, Purpose: AssertionMethod}
		proof := jwt
		proof.Format, proof.OwnDIDKey = "JwtProof2020", true
		for name, order := range map[string][]Signed{"JWT first": {jwt, proof, jwt}, "JwtProof2020 first": {proof, jwt, proof}} {
			t.Run(kid+", "+name, func(t *testing.T) {
				resolver := didmemo.New(verificationmethod.NewStaticResolver(doc, verificationmethod.NewDIDDocument(other, theirs)))
				for i, signed := range order {
					err := Verify(context.Background(), resolver, signed, func(*ecdsa.PublicKey, string) error { return nil })
					if (err != nil) != signed.OwnDIDKey {
						t.Errorf("%s: %v", fmt.Sprint(i, " ", signed.Format), err)
					}
				}
			})
		}
	}

	// The method at other is now of a type VC-JOSE-COSE §4.2 does not take.
	theirs.Type = "JsonWebKey2020"
	old := Signed{Format: "JWT", Claims: claims, Registered: claims, Header: map[string]interface{}{"kid": other + "#k"}, Kid: other + "#k", Purpose: AssertionMethod}
	jose := old
	jose.TokenKey = true
	for name, order := range map[string][]Signed{"VC 1.1 JWT first": {old, jose, old}, "vc+jwt first": {jose, old, jose}} {
		resolver := didmemo.New(verificationmethod.NewStaticResolver(doc, verificationmethod.NewDIDDocument(other, theirs)))
		for i, signed := range order {
			err := Verify(context.Background(), resolver, signed, func(*ecdsa.PublicKey, string) error { return nil })
			if signed.TokenKey != errors.Is(err, verificationmethod.ErrMethodNotFound) || !signed.TokenKey && err != nil {
				t.Errorf("%s, %d: err = %v, want a refusal: %v", name, i, err, signed.TokenKey)
			}
		}
	}
}
