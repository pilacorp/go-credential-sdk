package vc_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// Every token format verifies with a key the issuer's document lists, whatever
// the scheme of its URL and whichever document defines it (CID 1.0 §2.3, §3.3;
// VC-JOSE-COSE §4.2), and with no other key. A JSON credential is compared with
// its issuer, so the key of another DID does not sign one alone. Every rule is in
// signerkey's TestVerify_KeyTheSignerLists.
func TestVerify_TokenOfAKeyTheIssuerLists(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	const v1, v2 = "https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2"
	body := func(context, issuer string) map[string]interface{} {
		return map[string]interface{}{"@context": []interface{}{context}, "type": []interface{}{"VerifiableCredential"}, "issuer": issuer, "credentialSubject": map[string]interface{}{"id": "did:example:subject"}}
	}
	formats := map[string]func(issuer, kid string) []byte{
		"vc+jwt": func(issuer, kid string) []byte {
			return []byte(signJOSEByHand(t, prov, "vc+jwt", kid, body(v2, issuer)))
		},
		"vc+sd-jwt": func(issuer, kid string) []byte {
			return []byte(signJOSEByHand(t, prov, "vc+sd-jwt", kid, body(v2, issuer)) + "~")
		},
		"VC 1.1 JWT": func(issuer, kid string) []byte {
			vcClaim := body(v1, issuer)
			vcClaim["issuanceDate"] = "2024-01-01T00:00:00Z"
			return []byte(signJOSEByHand(t, prov, "JWT", kid, map[string]interface{}{"iss": issuer, "nbf": 1704067200, "vc": vcClaim}))
		},
		"vc+cose": func(issuer, kid string) []byte {
			raw, err := json.Marshal(body(v2, issuer))
			if err != nil {
				t.Fatal(err)
			}
			msg, err := cose.Sign1(cose.Protected{Alg: cose.AlgES256, Kid: kid, Typ: "application/vc+cose", Claims: &cose.CWTClaims{Iat: cose.IntDate(time.Now().Unix())}}, raw, signP256COSE(key))
			if err != nil {
				t.Fatal(err)
			}
			return msg
		},
	}
	const web, did, other, otherWeb = "https://university.example/issuers/565049", "did:example:lists", "did:example:defines", "https://b.example/7"
	const badPort = "https://keys.example:bad/1"
	bare := web + "/keys/1"
	method := func(id, controller string) vmpkg.VerificationMethodEntry {
		vm := mustP256VM(t, "did:example:x", "x", &key.PublicKey)
		vm.ID, vm.Controller, vm.Type = id, controller, "JsonWebKey"
		return vm
	}
	for _, tc := range []struct {
		name, issuer, kid string
		lists             []string // by the issuer
		ok                bool
	}{
		{"https issuer", web, web + "#key-1", []string{web + "#key-1"}, true},
		{"https issuer, kid without a fragment", web, bare, []string{bare}, true},
		{"key of another DID, listed", did, other + "#key-1", []string{other + "#key-1"}, true},
		{"key of an https document, listed", did, otherWeb + "#key-1", []string{otherWeb + "#key-1"}, true},
		{"https kid without a host", web, "https://", []string{"https://"}, false},
		{"https kid with a bad port", web, badPort, []string{badPort}, false},
		{"key of another DID, not listed", did, other + "#key-1", nil, false},
		{"key of an https document, not listed", web, otherWeb + "#key-1", []string{web + "#key-1"}, false},
	} {
		resolver := vmpkg.NewStaticResolver(
			&vmpkg.DIDDocument{ID: tc.issuer, VerificationMethod: []vmpkg.VerificationMethodEntry{method(web+"#key-1", web), method(bare, web), method("https://", web), method(badPort, web)}, AssertionMethod: tc.lists},
			vmpkg.NewDIDDocument(other, method(other+"#key-1", other)),
			vmpkg.NewDIDDocument(otherWeb, method(otherWeb+"#key-1", otherWeb)))
		for format, sign := range formats {
			_, err := vc.ParseCredential(sign(tc.issuer, tc.kid), vc.WithResolver(resolver), vc.WithVerifyProof())
			if (err == nil) != tc.ok {
				t.Errorf("%s, %s: err = %v, want ok %v", format, tc.name, err, tc.ok)
			}
		}
	}

	// A method without a fragment signs a token, by default and pinned, and no JSON
	// credential, on which it would not verify.
	for _, issuer := range []string{did, web} {
		id := issuer + "/keys/1"
		resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(issuer, method(id, issuer)))
		for _, pin := range [][]vc.CredentialOpt{nil, {vc.WithVerificationMethodKey(id)}} {
			contents := vc.CredentialContents{Context: []interface{}{v2}, Types: []string{"VerifiableCredential"}, Issuer: issuer, Subject: []vc.Subject{{ID: "did:example:subject"}}}
			c, err := vc.NewJOSECredential(contents, append(pin, vc.WithResolver(resolver))...)
			if err == nil {
				err = c.AddProofByProvider(prov)
			}
			if err == nil {
				err = c.Verify(vc.WithResolver(resolver))
			}
			if err != nil {
				t.Errorf("issuer %s, key %s, %d options: %v", issuer, id, len(pin), err)
			}
			j, err := vc.NewJSONCredential(contents)
			if err != nil {
				t.Fatal(err)
			}
			if err := j.AddProofByProvider(prov, append(pin, vc.WithResolver(resolver))...); !errors.Is(err, vmpkg.ErrMethodNotFound) {
				t.Errorf("JSON credential of %s with key %s: err = %v, want ErrMethodNotFound", issuer, id, err)
			}
		}
	}

	// The builders sign what verifies: by default, and with the pinned key.
	for _, issuer := range []string{did, web} {
		resolver := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(issuer, method(issuer+"#key-1", issuer)))
		for _, pin := range [][]vc.CredentialOpt{nil, {vc.WithVerificationMethodKey("key-1")}, {vc.WithVerificationMethodKey(issuer + "#key-1")}} {
			contents := vc.CredentialContents{Context: []interface{}{v2}, Types: []string{"VerifiableCredential"}, Issuer: issuer, Subject: []vc.Subject{{ID: "did:example:subject"}}}
			c, err := vc.NewJOSECredential(contents, append(pin, vc.WithResolver(resolver))...)
			if err == nil {
				err = c.AddProofByProvider(prov)
			}
			if err == nil {
				err = c.Verify(vc.WithResolver(resolver))
			}
			if err != nil {
				t.Errorf("issuer %s, %d options: %v", issuer, len(pin), err)
			}
			j, err := vc.NewJSONCredential(contents)
			if err != nil {
				t.Fatal(err)
			}
			if err := j.AddProofByProvider(prov, append(pin, vc.WithResolver(resolver))...); (err == nil) != (issuer == did) {
				t.Errorf("JSON credential of %s: err = %v, want only a DID to sign", issuer, err)
			}
		}
	}
}

// The builders refuse, before anything is signed, a key Verify refuses for its type,
// seen here when the document gives the same key another type after the build,
// pinned or taken by default, and say it with the same error. A VC 1.1 JWT is held to no
// type. Every type and route of Verify is in signerkey's TestVerify_TypeOfTheKey.
func TestBuild_TypeOfTheKey(t *testing.T) {
	const did, web, other = "did:example:issuer", "https://university.example/issuers/565049", "did:example:other"
	const v1, v2 = "https://www.w3.org/2018/credentials/v1", "https://www.w3.org/ns/credentials/v2"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	method := func(id, controller, typ string) vmpkg.VerificationMethodEntry {
		vm := mustP256VM(t, "did:example:x", "x", &key.PublicKey)
		vm.ID, vm.Controller, vm.Type = id, controller, typ
		return vm
	}
	type token interface {
		vc.Credential
		AddProofByProvider(signer.SignerProvider, ...vc.CredentialOpt) error
	}
	builders := map[string]func(issuer string, opts ...vc.CredentialOpt) (token, error){}
	contents := func(context, issuer string) vc.CredentialContents {
		return vc.CredentialContents{Context: []interface{}{context}, Types: []string{"VerifiableCredential"}, Issuer: issuer,
			ValidFrom: time.Now().Add(-time.Hour), Subject: []vc.Subject{{ID: "did:example:subject", CustomFields: map[string]interface{}{"name": "A"}}}}
	}
	builders["vc+jwt"] = func(issuer string, opts ...vc.CredentialOpt) (token, error) {
		return vc.NewJOSECredential(contents(v2, issuer), opts...)
	}
	builders["vc+sd-jwt"] = func(issuer string, opts ...vc.CredentialOpt) (token, error) {
		return vc.NewJOSECredential(contents(v2, issuer), append(opts, vc.WithSDSelectivePaths([]string{"credentialSubject.name"}))...)
	}
	builders["vc+cose"] = func(issuer string, opts ...vc.CredentialOpt) (token, error) {
		return vc.NewCOSECredential(contents(v2, issuer), opts...)
	}
	builders["VC 1.1 JWT"] = func(issuer string, opts ...vc.CredentialOpt) (token, error) {
		return vc.NewJWTCredential(contents(v1, issuer), opts...)
	}

	for _, tc := range []struct {
		name, issuer, id string
		pinOnly, anyType bool
	}{
		{"own key of a DID", did, did + "#key-1", false, true},
		{"own key of a DID, no fragment", did, did + "/keys/1", false, false},
		{"own key of an https issuer", web, web + "#key-1", false, false},
		{"own key of an https issuer, no fragment", web, web + "/keys/1", false, false},
		{"key of another DID", did, other + "#key-1", true, false},
		{"key of a DID, for an https issuer", web, other + "#key-1", true, false},
	} {
		resolverOf := func(typ string) vc.CredentialOpt {
			docs := []*vmpkg.DIDDocument{{ID: tc.issuer, AssertionMethod: []string{tc.id}}}
			if tc.pinOnly {
				docs = append(docs, vmpkg.NewDIDDocument(other, method(tc.id, other, typ)))
			} else {
				docs[0].VerificationMethod = []vmpkg.VerificationMethodEntry{method(tc.id, tc.issuer, typ)}
			}
			return vc.WithResolver(vmpkg.NewStaticResolver(docs...))
		}
		for _, typ := range []string{"JsonWebKey", "JsonWebKey2020"} {
			resolver := resolverOf(typ)
			for _, pin := range [][]vc.CredentialOpt{{vc.WithVerificationMethodKey(tc.id)}, nil} {
				if pin == nil && tc.pinOnly {
					continue
				}
				for format, build := range builders {
					c, err := build(tc.issuer, append(pin, resolver)...)
					anyType := tc.anyType || format == "VC 1.1 JWT"
					if typ != "JsonWebKey" && !anyType {
						if !errors.Is(err, vmpkg.ErrMethodNotFound) {
							t.Errorf("%s, %s, %s, %d pins: err = %v, want ErrMethodNotFound", format, tc.name, typ, len(pin), err)
						}
						continue
					}
					if err == nil {
						err = c.AddProofByProvider(prov)
					}
					if err == nil {
						err = c.Verify(resolver)
					}
					if err != nil {
						t.Errorf("%s, %s, %s, %d pins: %v", format, tc.name, typ, len(pin), err)
						continue
					}
					if err := c.Verify(resolverOf("JsonWebKey2020")); anyType && err != nil || !anyType && !errors.Is(err, vmpkg.ErrMethodNotFound) {
						t.Errorf("%s, %s, the type changed after the build: err = %v, want it to verify: %v", format, tc.name, err, anyType)
					}
				}
			}
		}
	}

	// An https issuer signs with its JsonWebKey, although a later method holds the same key in another form.
	resolver := vc.WithResolver(vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(web, method(web+"#key-1", web, "JsonWebKey"), method(web+"#key-2", web, "JsonWebKey2020"))))
	for format, build := range builders {
		c, err := build(web, resolver)
		if err == nil {
			err = c.AddProofByProvider(prov)
		}
		if err == nil {
			err = c.Verify(resolver)
		}
		if err != nil {
			t.Errorf("%s, https issuer with its key in two forms: %v", format, err)
		}
	}
}

// A proof on a JSON document takes a key under a DID URL only, so a pin that is none
// is refused before the resolver, which may be a network request, is asked.
func TestAddProof_JSONPinIsCheckedBeforeALookup(t *testing.T) {
	const did = "did:example:issuer"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prov, err := signer.NewP256Provider(key)
	if err != nil {
		t.Fatal(err)
	}
	contents := vc.CredentialContents{Context: []interface{}{"https://www.w3.org/ns/credentials/v2"}, Types: []string{"VerifiableCredential"}, Issuer: did, Subject: []vc.Subject{{ID: "did:example:subject"}}}
	for _, pin := range []string{did + "/keys/1", did, "https://b.example/7#key-1", "https://b.example/7/keys/1"} {
		r := &countingResolver{inner: vmpkg.NewStaticResolver()}
		opts := []vc.CredentialOpt{vc.WithResolver(r), vc.WithVerificationMethodKey(pin)}
		j, err := vc.NewJSONCredential(contents)
		if err != nil {
			t.Fatal(err)
		}
		sd, err := vc.NewECDSASDCredential(contents)
		if err != nil {
			t.Fatal(err)
		}
		for name, err := range map[string]error{"JSON": j.AddProofByProvider(prov, opts...), "ecdsa-sd": sd.AddProofByProvider(prov, nil, opts...)} {
			if !errors.Is(err, vmpkg.ErrMethodNotFound) {
				t.Errorf("%s, pin %s: err = %v, want ErrMethodNotFound", name, pin, err)
			}
		}
		if r.calls != 0 {
			t.Errorf("pin %s: the resolver was asked %d times, want 0", pin, r.calls)
		}
	}

	// JSON pins remain DID fragments even when a token can name the URN itself.
	urn := mustP256VM(t, did, "key-1", &key.PublicKey)
	urn.ID = "urn:example:key:1"
	past := time.Now().Add(-time.Hour)
	urn.Revoked = &past
	onlyURN := vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, urn))
	cred, err := vc.NewJSONCredential(contents)
	if err != nil {
		t.Fatal(err)
	}
	if err := cred.AddProofByProvider(prov, vc.WithResolver(onlyURN), vc.WithVerificationMethodKey(urn.ID)); !errors.Is(err, vmpkg.ErrMethodNotFound) {
		t.Errorf("JSON pin without a matching DID fragment: %v, want ErrMethodNotFound", err)
	}

	// An HTTPS issuer can still collect a proof from a different party's DID.
	contents.Issuer = "https://issuer.example/1"
	j, err := vc.NewJSONCredential(contents)
	if err != nil {
		t.Fatal(err)
	}
	m := mustP256VM(t, did, "key-1", &key.PublicKey)
	r := &countingResolver{inner: vmpkg.NewStaticResolver(vmpkg.NewDIDDocument(did, m))}
	if err := j.AddProofByProvider(prov, vc.WithResolver(r), vc.WithVerificationMethodKey(m.ID)); err != nil || r.calls != 1 {
		t.Fatalf("DID pin: %v after %d lookups, want success after one", err, r.calls)
	}
	if err := j.Verify(vc.WithResolver(r)); !errors.Is(err, vc.ErrSignerNotIssuer) {
		t.Errorf("third-party proof alone: %v, want ErrSignerNotIssuer", err)
	}
}
