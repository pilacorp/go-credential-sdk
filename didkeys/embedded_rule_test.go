package didkeys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
)

type rawDoc []byte

func (r rawDoc) Resolve(context.Context, string) ([]byte, error) { return r, nil }

// One DID document gives the same assertionMethod key on the DC path
// (didresolver), on the VC path (HTTPResolver, then DIDDocument.MethodFor)
// and through didkeys: an embedded method is read as written for its
// relationship (lead decision; CID 1.0 §3.4 leaves two methods of one id
// undefined; a revocation counts for the id, see
// TestKeysRefusesAnIDRevokedInAnyEntry), and two different methods of one id within one relationship
// refuse the document on every path.
func TestEmbeddedMethodsReadOneWayOnEveryPath(t *testing.T) {
	const did = "did:example:emb"
	newJWK := func() (map[string]any, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := k.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		enc := base64.RawURLEncoding.EncodeToString
		return map[string]any{"kty": "EC", "crv": "P-256", "x": enc(pt[1:33]), "y": enc(pt[33:])}, pt
	}
	a, aPt := newJWK()
	b, bPt := newJWK()
	method := func(id string, jwk map[string]any, extra ...string) map[string]any {
		m := map[string]any{"id": id, "type": "JsonWebKey2020", "controller": did, "publicKeyJwk": jwk}
		for i := 0; i+1 < len(extra); i += 2 {
			m[extra[i]] = extra[i+1]
		}
		return m
	}
	withAlg := map[string]any{}
	for k, v := range a {
		withAlg[k] = v
	}
	withAlg["alg"] = "ES256"

	for _, tc := range []struct {
		name string
		doc  map[string]any
		want []byte // the assertionMethod key of did#k1; nil for none
	}{
		{"listed A, assertionMethod embeds B", map[string]any{
			"id": did, "verificationMethod": []any{method(did+"#k1", a)},
			"assertionMethod": []any{method(did+"#k1", b)}}, bPt},
		{"listed A, assertionMethod embeds B by a relative id", map[string]any{
			"id": did, "verificationMethod": []any{method(did+"#k1", a)},
			"assertionMethod": []any{method("#k1", b)}}, bPt},
		{"listed A, assertionMethod embeds B twice, by two relative ids", map[string]any{
			"id": did, "verificationMethod": []any{method("#k1", a)},
			"assertionMethod": []any{method("//example:emb#k1", b), method("#k1", b)}}, bPt},
		{"the same in the other order", map[string]any{
			"id": did, "verificationMethod": []any{method("#k1", a)},
			"assertionMethod": []any{method("#k1", b), method("//example:emb#k1", b)}}, bPt},
		{"authentication embeds A, assertionMethod embeds B", map[string]any{
			"id": did, "authentication": []any{method(did+"#k1", a)},
			"assertionMethod": []any{method(did+"#k1", b)}}, bPt},
		{"only embedded", map[string]any{
			"id": did, "assertionMethod": []any{method(did+"#k1", b)}}, bPt},
		{"listed A, assertionMethod embeds A with alg", map[string]any{
			"id": did, "verificationMethod": []any{method(did+"#k1", a)},
			"assertionMethod": []any{method(did+"#k1", withAlg)}}, aPt},
		{"assertionMethod embeds two different methods of one id", map[string]any{
			"id": did, "assertionMethod": []any{method(did+"#k1", a), method(did+"#k1", b)}}, nil},
		{"assertionMethod references listed A and embeds B under its id", map[string]any{
			"id": did, "verificationMethod": []any{method(did+"#k1", a)},
			"assertionMethod": []any{did + "#k1", method(did+"#k1", b)}}, nil},
		{"embedded method names its JWK in another case", map[string]any{
			"id": did, "assertionMethod": []any{map[string]any{"id": did + "#k1", "type": "JsonWebKey2020", "controller": did, "PublicKeyJwk": b}}}, nil},
		{"assertionMethod embeds B and lists a bare id k1, which names no method", map[string]any{
			"id": did, "verificationMethod": []any{method(did+"#k1", a)},
			"assertionMethod": []any{method(did+"#k1", b), "k1"}}, bPt},
		{"listed and referenced by relative ids", map[string]any{
			"id": did, "verificationMethod": []any{method("#k1", a)},
			"assertionMethod": []any{"#k1"}}, aPt},
		{"assertionMethod embeds a method with a bare id, which names no method of this DID", map[string]any{
			"id": did, "assertionMethod": []any{method("k1", b)}}, nil},
		{"embedded method names revoked in another case", map[string]any{
			"id": did, "assertionMethod": []any{method(did+"#k1", b, "Revoked", "2020-01-01T00:00:00Z", "RevocationReason", "keyCompromise")}}, bPt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(tc.doc)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string][]byte{}

			dc, err := didresolver.New(didresolver.Config{Resolver: rawDoc(body)})
			if err != nil {
				t.Fatal(err)
			}
			if keys, err := dc.Keys(context.Background(), did); err == nil && len(keys) == 1 {
				got["DC"], _ = keys[0].Public.(*ecdsa.PublicKey).Bytes()
			}

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
			defer srv.Close()
			hr := verificationmethod.NewHTTPResolver(srv.URL, verificationmethod.WithHTTPClient(srv.Client()))
			if doc, err := hr.ResolveDocument(context.Background(), did); err == nil {
				if vm, err := doc.MethodFor("assertionMethod", did+"#k1"); err == nil && vm.Revoked == nil {
					if pub, err := verificationmethod.ECPubFromVM(vm); err == nil {
						got["VC"], _ = pub.Bytes()
					}
				}
			}

			dk, err := NewResolver(hr)
			if err != nil {
				t.Fatal(err)
			}
			if keys, err := dk.Keys(context.Background(), did); err == nil && len(keys) == 1 {
				got["didkeys"], _ = keys[0].Public.(*ecdsa.PublicKey).Bytes()
			}

			for _, path := range []string{"DC", "VC", "didkeys"} {
				if !bytes.Equal(got[path], tc.want) {
					t.Errorf("%s path: key %x, want %x", path, got[path], tc.want)
				}
			}
		})
	}
}
