package signerkey

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

// A key that another document defines is refused when any entry of its id, in that
// document or in the signer's, revokes it. The signer's may list it by reference only.
func TestVerify_KeyRevokedInAnyEntryOfEitherDocument(t *testing.T) {
	const s, b = "did:example:s", "did:example:b"
	key := newKey(t)
	jwk := jwkMethod("", b, &key.PublicKey).PublicKeyJwk
	entry := func(id, more string) string {
		return fmt.Sprintf(`{"id":%q,"type":"JsonWebKey","controller":%q,"publicKeyJwk":{"kty":"EC","crv":"secp256k1","x":%q,"y":%q}%s}`,
			id, b, jwk.X, jwk.Y, more)
	}
	const revoked = `,"revoked":"2020-01-01T00:00:00Z"`
	lists := []string{"verificationMethod", "authentication", "assertionMethod", "keyAgreement", "capabilityInvocation", "capabilityDelegation"}
	// document lists id under the purpose, after the entries of extra.
	decode := func(did string, p Purpose, listed string, extra map[string]string) (*verificationmethod.DIDDocument, error) {
		text := fmt.Sprintf(`{"@context":["https://www.w3.org/ns/cid/v1"],"id":%q`, did)
		for _, name := range lists {
			elems := extra[name]
			if name == p.String() {
				if elems != "" {
					elems += ","
				}
				elems += listed
			}
			text += fmt.Sprintf(`,%q:[%s]`, name, elems)
		}
		var doc verificationmethod.DIDDocument
		return &doc, json.Unmarshal([]byte(text+"}"), &doc)
	}
	document := func(t *testing.T, did string, p Purpose, listed string, extra map[string]string) *verificationmethod.DIDDocument {
		doc, err := decode(did, p, listed, extra)
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	var accept didresolver.AcceptKeyFunc
	verify := func(p Purpose, signer *verificationmethod.DIDDocument, owner *verificationmethod.DIDDocument, kid string) error {
		claims := map[string]interface{}{"issuer": signer.ID, "holder": signer.ID, "iss": signer.ID}
		return Verify(context.Background(), &documentResolver{docs: docs{b: owner, signer.ID: signer}},
			Signed{Format: "JWT", Claims: claims, Registered: claims, Purpose: p, Kid: kid, AcceptKey: accept},
			func(pub *ecdsa.PublicKey, _ string) error {
				if !key.PublicKey.Equal(pub) {
					return errSignature
				}
				return nil
			})
	}

	for _, p := range []Purpose{AssertionMethod, Authentication} {
		const id = b + "#k"
		ref := fmt.Sprintf("%q", id)
		clean := map[string]string{"verificationMethod": entry(id, "")}
		owner := document(t, b, p, ref, clean)
		signers := map[string]string{"by reference": ref, "embedded": entry(id, "")}
		for form, listed := range signers {
			if err := verify(p, document(t, s, p, listed, nil), owner, id); err != nil {
				t.Errorf("%s, %s, %s: refused with nothing revoked: %v", p, id, form, err)
			}
			for _, name := range lists {
				if name == p.String() {
					continue // the list of the key itself: two entries of one id there are an invalid document
				}
				signer := document(t, s, p, listed, map[string]string{name: entry(id, revoked)})
				if err := verify(p, signer, owner, id); !errors.Is(err, verificationmethod.ErrKeyRevoked) {
					t.Errorf("%s, %s, %s: revoked in %s of the signer's document: err = %v", p, id, form, name, err)
				}
			}
		}
		// verificationMethod of either document lists the key as expired: that holds
		// where the purpose embeds it with no expires, and another relationship's does not count.
		const expired = `,"expires":"2020-01-01T00:00:00Z"`
		for _, name := range lists {
			if name == p.String() {
				continue
			}
			extra := map[string]string{name: entry(id, expired)}
			for side, err := range map[string]error{
				"signer": verify(p, document(t, s, p, entry(id, ""), extra), owner, id),
				"key":    verify(p, document(t, s, p, ref, nil), document(t, b, p, entry(id, ""), extra), id),
			} {
				if name != "verificationMethod" && err != nil || name == "verificationMethod" && (err == nil || !strings.Contains(err.Error(), "expired at 2020-01-01T00:00:00Z")) {
					t.Errorf("%s: expired in %s of the document of the %s: err = %v", p, name, side, err)
				}
			}
		}
		// A verifier's own rule is asked about entries that are there: the key, and
		// what the signer's document says of it, which is nothing by reference only.
		dated := document(t, b, p, ref, map[string]string{"verificationMethod": entry(id, `,"expires":"2999-01-01T00:00:00Z"`)})
		for _, tc := range []struct {
			extra map[string]string
			asked int
		}{{nil, 1}, {map[string]string{"keyAgreement": entry(id, revoked)}, 1}, {map[string]string{"keyAgreement": entry(id, revoked+`,"expires":"2999-01-01T00:00:00Z"`)}, 2}} {
			asked := 0
			accept = func(k didresolver.KeyInfo) bool { asked++; return !k.Expires.IsZero() }
			err := verify(p, document(t, s, p, ref, tc.extra), dated, id)
			if (err == nil) != (tc.extra == nil || tc.asked == 2) || asked != tc.asked {
				t.Errorf("%s, by reference, rule that needs expires, signer also holds %v: asked %d times, want %d; err = %v", p, tc.extra, asked, tc.asked, err)
			}
		}
		accept = nil

		// A resolver that decodes every answer into one variable.
		var shared verificationmethod.DIDDocument
		texts := map[string]*verificationmethod.DIDDocument{b: owner, s: document(t, s, p, entry(id, revoked), nil)}
		claims := map[string]interface{}{"issuer": s, "holder": s, "iss": s}
		err := Verify(context.Background(), resolverFunc(func(did string) *verificationmethod.DIDDocument { shared = *texts[did]; return &shared }),
			Signed{Format: "JWT", Claims: claims, Registered: claims, Purpose: p, Kid: id}, func(*ecdsa.PublicKey, string) error { return nil })
		if !errors.Is(err, verificationmethod.ErrKeyRevoked) {
			t.Errorf("%s, one variable for both documents, revoked copy: err = %v", p, err)
		}

		for _, name := range lists[1:] {
			if name == p.String() {
				continue
			}
			both := map[string]string{"verificationMethod": clean["verificationMethod"], name: entry(id, revoked)}
			if err := verify(p, document(t, s, p, ref, nil), document(t, b, p, ref, both), id); !errors.Is(err, verificationmethod.ErrKeyRevoked) {
				t.Errorf("%s, %s: revoked in %s of the key's own document: err = %v", p, id, name, err)
			}
		}

		// One path id written both ways: every spelling is one id to a revocation.
		for _, tc := range []struct{ embedded, other string }{{"k", b + "/k"}, {"k", "k"}, {b + "/k", "k"}} {
			for _, name := range lists {
				if name == p.String() {
					continue
				}
				forms := map[string]string{"embedded": entry(tc.embedded, "")}
				if tc.embedded == "k" && tc.other != "k" { // the others are refused at decoding
					forms["named and embedded"] = `"k",` + forms["embedded"]
				}
				for form, listed := range forms {
					doc, decodeErr := decode(b, p, listed, map[string]string{name: entry(tc.other, revoked)})
					want := verificationmethod.ErrKeyRevoked
					if form != "embedded" && name == "verificationMethod" { // the list names one method and embeds another of the same id
						want = verificationmethod.ErrInvalidDocument
					}
					for _, kid := range []string{"k", b + "/k"} {
						err := decodeErr // a document with two methods of one id may be refused here already
						if err == nil {
							err = verify(p, doc, doc, kid)
						}
						if !errors.Is(err, want) {
							t.Errorf("%s, kid %s, %q %s, %q revoked in %s: err = %v", p, kid, tc.embedded, form, tc.other, name, err)
						}
					}
				}
			}
		}
	}
}

type resolverFunc func(did string) *verificationmethod.DIDDocument

func (f resolverFunc) ResolveDocument(_ context.Context, did string) (*verificationmethod.DIDDocument, error) {
	return f(did), nil
}
