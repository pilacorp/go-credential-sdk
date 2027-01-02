package vp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	vmpkg "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/credential/vp"
)

type provable interface {
	vc.Credential
	AddProofByProvider(signer.SignerProvider, ...vc.CredentialOpt) error
}

// resolverFunc answers from a function.
type resolverFunc func(did string) *vmpkg.DIDDocument

func (f resolverFunc) ResolveDocument(_ context.Context, did string) (*vmpkg.DIDDocument, error) {
	return f(did), nil
}

// A presentation can carry many credentials of one issuer, whose document can list thousands of entries. The document
// is read once for all of them: between two credentials the issuer's entries are rewritten here, so that whoever
// reads them again finds both keys revoked and neither one listed.
func TestVerify_ReadsAnIssuersDocumentOnce(t *testing.T) {
	const issuer, other = "did:example:read-once", "did:example:read-between"
	var keys []*ecdsa.PrivateKey
	for range 2 {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	document := func(did string) *vmpkg.DIDDocument {
		vms := []vmpkg.VerificationMethodEntry{mustP256VM(t, did, "key-1", &keys[0].PublicKey), mustP256VM(t, did, "key-2", &keys[1].PublicKey)}
		for i := range 6 {
			vms = append(vms, mustP256VM(t, did, fmt.Sprint("unused-", i), &keys[0].PublicKey))
		}
		return vmpkg.NewDIDDocument(did, vms...)
	}
	decoded := func(doc *vmpkg.DIDDocument) *vmpkg.DIDDocument {
		out := new(vmpkg.DIDDocument)
		if err := json.Unmarshal(mustMarshal(t, doc), out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	rewrite := func(doc *vmpkg.DIDDocument) {
		revoked := time.Now().Add(-time.Hour)
		for i := range doc.VerificationMethod[2:] {
			vm := &doc.VerificationMethod[2+i]
			vm.ID, vm.Revoked = fmt.Sprintf("%s#key-%d", doc.ID, 1+i%2), &revoked
		}
		for i := range doc.AssertionMethod {
			doc.AssertionMethod[i] = "#gone"
		}
	}

	signing := resolverFunc(document)
	for form, credential := range map[string]func(vc.CredentialContents, ...vc.CredentialOpt) (provable, error){
		"vc+jwt": func(c vc.CredentialContents, o ...vc.CredentialOpt) (provable, error) {
			return vc.NewJOSECredential(c, o...)
		},
		"vc+cose": func(c vc.CredentialContents, o ...vc.CredentialOpt) (provable, error) {
			return vc.NewCOSECredential(c, o...)
		},
		"Data Integrity": func(c vc.CredentialContents, o ...vc.CredentialOpt) (provable, error) {
			return vc.NewJSONCredential(c, o...)
		},
	} {
		issued := func(did string, key int) vc.Credential {
			prov, err := signer.NewP256Provider(keys[key-1])
			if err != nil {
				t.Fatal(err)
			}
			named := []vc.CredentialOpt{vc.WithVerificationMethodKey(fmt.Sprint("key-", key)), vc.WithResolver(signing)}
			cred, err := credential(joseVPCredentialContents(did), named...)
			if err != nil {
				t.Fatal(err)
			}
			if form != "Data Integrity" {
				named = nil // the token was built with its kid
			}
			if err := cred.AddProofByProvider(prov, named...); err != nil {
				t.Fatal(err)
			}
			return cred
		}
		pres, err := vp.NewJSONPresentation(envelopedVPContents(issued(issuer, 1), issued(other, 1), issued(issuer, 1), issued(issuer, 2)))
		if err != nil {
			t.Fatal(err)
		}
		contents, err := pres.GetContents()
		if err != nil {
			t.Fatal(err)
		}
		for how, doc := range map[string]*vmpkg.DIDDocument{"built in Go": document(issuer), "decoded": decoded(document(issuer))} {
			t.Run(form+", "+how, func(t *testing.T) {
				verify := func() error {
					_, err := vp.ParsePresentation(contents, vp.WithVCValidation(vc.WithResolver(resolverFunc(func(did string) *vmpkg.DIDDocument {
						if did == issuer {
							return doc
						}
						rewrite(doc)
						return document(did)
					}))))
					return err
				}
				if err := verify(); err != nil {
					t.Errorf("the document was read again: %v", err)
				}
				if err := verify(); !errors.Is(err, vmpkg.ErrKeyRevoked) && !errors.Is(err, vmpkg.ErrInvalidDocument) {
					t.Errorf("the rewritten document: %v, want it refused", err)
				}
			})
		}
	}
}
