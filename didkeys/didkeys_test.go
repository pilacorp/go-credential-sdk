package didkeys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/issuerkey"
)

const testDID = "did:example:issuer"

func p256VM(did, fragment string) verificationmethod.VerificationMethodEntry {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	priv.X.FillBytes(xb)
	priv.Y.FillBytes(yb)
	return verificationmethod.VerificationMethodEntry{
		ID:         did + "#" + fragment,
		Type:       "JsonWebKey2020",
		Controller: did,
		PublicKeyJwk: &verificationmethod.JWK{
			Kty: "EC",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(xb),
			Y:   base64.RawURLEncoding.EncodeToString(yb),
		},
	}
}

type staticResolver struct {
	docs map[string]*verificationmethod.DIDDocument
	err  error
}

func (s *staticResolver) ResolveDocument(_ context.Context, did string) (*verificationmethod.DIDDocument, error) {
	if s.err != nil {
		return nil, s.err
	}
	doc, ok := s.docs[did]
	if !ok {
		return nil, verificationmethod.ErrDIDNotFound
	}
	return doc, nil
}

func newDoc(did string, vms []verificationmethod.VerificationMethodEntry, assertionRefs []string) *verificationmethod.DIDDocument {
	return &verificationmethod.DIDDocument{
		ID:                 did,
		VerificationMethod: vms,
		AssertionMethod:    assertionRefs,
	}
}

func keysOf(t *testing.T, p verificationmethod.ResolverProvider, cfg ...Config) ([]issuerkey.PublicKey, error) {
	t.Helper()
	c := Config{Provider: p}
	if len(cfg) > 0 {
		c = cfg[0]
		c.Provider = p
	}
	r, err := NewResolverWithConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	return r.Keys(context.Background(), testDID)
}

func kids(keys []issuerkey.PublicKey) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = k.KID
	}
	return out
}

// The document goes through didresolver: a relative reference under
// assertionMethod resolves against the DID, and a method didresolver's rule
// refuses (revoked with no reason, in the past) is left out.
func TestKeys_ReadsTheDocumentThroughDidresolver(t *testing.T) {
	good := p256VM(testDID, "key-1")
	revoked := p256VM(testDID, "key-2")
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	revoked.Revoked = &past
	doc := newDoc(testDID, []verificationmethod.VerificationMethodEntry{good, revoked}, []string{"#key-1", testDID + "#key-2"})
	keys, err := keysOf(t, &staticResolver{docs: map[string]*verificationmethod.DIDDocument{testDID: doc}})
	if err != nil {
		t.Fatal(err)
	}
	if got := kids(keys); len(got) != 1 || got[0] != testDID+"#key-1" {
		t.Fatalf("keys = %v, want only %s#key-1", got, testDID)
	}
}

// By default a revoked key is left out whatever its reason, as vc and vp refuse
// it, with any digitalcredential this module is built with.
func TestKeys_DefaultAcceptsNoRevokedKey(t *testing.T) {
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	for _, reason := range []string{"", "superseded", "cessationOfOperation", "keyCompromise"} {
		for revoked, want := range map[*time.Time]int{&past: 0, &future: 1} {
			vm := p256VM(testDID, "key-1")
			vm.Revoked, vm.RevocationReason = revoked, reason
			doc := newDoc(testDID, []verificationmethod.VerificationMethodEntry{vm}, []string{vm.ID})
			keys, err := keysOf(t, &staticResolver{docs: map[string]*verificationmethod.DIDDocument{testDID: doc}})
			if err != nil || len(keys) != want {
				t.Errorf("%q, revoked %v: %d keys, err = %v; want %d", reason, revoked, len(keys), err, want)
			}
		}
	}
}

// Config.AcceptKey replaces didresolver.DefaultAcceptKey.
func TestKeys_AcceptKeyReplacesTheDefault(t *testing.T) {
	vm := p256VM(testDID, "key-1")
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	vm.Revoked = &past
	doc := newDoc(testDID, []verificationmethod.VerificationMethodEntry{vm}, []string{vm.ID})
	keys, err := keysOf(t, &staticResolver{docs: map[string]*verificationmethod.DIDDocument{testDID: doc}},
		Config{AcceptKey: func(didresolver.KeyInfo) bool { return true }})
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys = %v, err = %v; want the revoked key accepted", kids(keys), err)
	}
}

// What didresolver refuses in a document reaches the caller as
// ErrNoUsableKey: another document id (CID 1.0 §3.3), a deactivated DID
// (DID Resolution §4.4).
func TestKeys_RefusesWhatDidresolverRefuses(t *testing.T) {
	vm := p256VM(testDID, "key-1")
	other := newDoc("did:example:other", []verificationmethod.VerificationMethodEntry{vm}, []string{vm.ID})
	deactivated := newDoc(testDID, []verificationmethod.VerificationMethodEntry{vm}, []string{vm.ID})
	deactivated.DIDDocumentMetadata = map[string]interface{}{"deactivated": true}
	for name, doc := range map[string]*verificationmethod.DIDDocument{"other id": other, "deactivated": deactivated} {
		t.Run(name, func(t *testing.T) {
			_, err := keysOf(t, &staticResolver{docs: map[string]*verificationmethod.DIDDocument{testDID: doc}})
			if !errors.Is(err, issuerkey.ErrNoUsableKey) {
				t.Fatalf("err = %v, want ErrNoUsableKey", err)
			}
		})
	}
}

// The provider's errors: not found and an invalid document are
// ErrNoUsableKey, the latter with no text of the document; anything else
// passes through as a failed retrieval.
func TestKeys_MapsProviderErrors(t *testing.T) {
	transport := errors.New("dial tcp: connection refused")
	for _, tc := range []struct {
		name     string
		err      error
		noKey    bool
		mustLack string
	}{
		{"not found", fmt.Errorf("%w: 404", verificationmethod.ErrDIDNotFound), true, ""},
		{"refused by the resolver", fmt.Errorf("%w: 400", verificationmethod.ErrDIDNotSupported), false, ""},
		{"invalid document", fmt.Errorf("%w: parsing time \"secret-bytes\"", verificationmethod.ErrInvalidDocument), true, "secret-bytes"},
		{"transport", transport, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := keysOf(t, &staticResolver{err: tc.err})
			if errors.Is(err, issuerkey.ErrNoUsableKey) != tc.noKey {
				t.Fatalf("err = %v, want ErrNoUsableKey %v", err, tc.noKey)
			}
			// The provider's sentinel stays in the chain, so a caller can tell
			// a missing DID from an invalid document.
			for _, sentinel := range []error{verificationmethod.ErrDIDNotFound, verificationmethod.ErrDIDNotSupported, verificationmethod.ErrInvalidDocument} {
				if errors.Is(tc.err, sentinel) && !errors.Is(err, sentinel) {
					t.Fatalf("err = %v, want %v kept", err, sentinel)
				}
			}
			if tc.name == "refused by the resolver" {
				if !errors.Is(err, issuerkey.ErrIssuerNotSupported) {
					t.Fatalf("err = %v, want ErrIssuerNotSupported", err)
				}
				return
			}
			if !tc.noKey && !errors.Is(err, transport) {
				t.Fatalf("err = %v, want the transport cause wrapped", err)
			}
			if tc.mustLack != "" && strings.Contains(err.Error(), tc.mustLack) {
				t.Fatalf("err = %v quotes the document", err)
			}
		})
	}
}

// Through HTTPResolver: a method whose expires is not a date-time makes the
// document non-conforming (CID 1.0 §3.3), so the DID gives no key at all.
func TestKeys_RefusesADocumentWithAnUnreadableTime(t *testing.T) {
	good := p256VM(testDID, "key-1")
	bad := p256VM(testDID, "key-2")
	jwk := func(vm verificationmethod.VerificationMethodEntry) string {
		return fmt.Sprintf(`{"kty":"EC","crv":"P-256","x":%q,"y":%q}`, vm.PublicKeyJwk.X, vm.PublicKeyJwk.Y)
	}
	body := fmt.Sprintf(`{"id":%q,"verificationMethod":[
		{"id":%q,"type":"JsonWebKey2020","controller":%q,"publicKeyJwk":%s},
		{"id":%q,"type":"JsonWebKey2020","controller":%q,"publicKeyJwk":%s,"expires":"2027-01-01"}],
		"assertionMethod":[%q,%q]}`,
		testDID, good.ID, testDID, jwk(good), bad.ID, testDID, jwk(bad), good.ID, bad.ID)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
	defer srv.Close()
	keys, err := keysOf(t, verificationmethod.NewHTTPResolver(srv.URL))
	if !errors.Is(err, issuerkey.ErrNoUsableKey) || len(keys) != 0 {
		t.Fatalf("keys = %v, err = %v; want ErrNoUsableKey", kids(keys), err)
	}
}

func TestKeys_KeyFilterNarrows(t *testing.T) {
	vm := p256VM(testDID, "key-1")
	doc := newDoc(testDID, []verificationmethod.VerificationMethodEntry{vm}, []string{vm.ID})
	keys, err := keysOf(t, &staticResolver{docs: map[string]*verificationmethod.DIDDocument{testDID: doc}},
		Config{KeyFilter: func(pub crypto.PublicKey) bool { return false }})
	if err != nil || len(keys) != 0 {
		t.Fatalf("keys = %v, err = %v; want none", kids(keys), err)
	}
}

func TestNewResolver_NilProvider(t *testing.T) {
	if _, err := NewResolver(nil); err == nil {
		t.Fatal("accepted a nil provider")
	}
}

type nilDocResolver struct{}

func (nilDocResolver) ResolveDocument(context.Context, string) (*verificationmethod.DIDDocument, error) {
	return nil, nil
}

// Through HTTPResolver: a key whose JWK carries d or p, members of the
// private class, is refused as didresolver refuses it; the mark survives the
// adapter's re-encoding.
func TestKeys_RefusesAKeyWithAPrivatePart(t *testing.T) {
	vm := p256VM(testDID, "key-1")
	for _, member := range []string{"d", "p"} {
		t.Run(member, func(t *testing.T) {
			body := fmt.Sprintf(`{"id":%q,"verificationMethod":[{"id":%q,"type":"JsonWebKey2020","controller":%q,
				"publicKeyJwk":{"kty":"EC","crv":"P-256","x":%q,"y":%q,%q:"c2VjcmV0"}}],"assertionMethod":[%q]}`,
				testDID, vm.ID, testDID, vm.PublicKeyJwk.X, vm.PublicKeyJwk.Y, member, vm.ID)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer srv.Close()
			keys, err := keysOf(t, verificationmethod.NewHTTPResolver(srv.URL))
			if err != nil || len(keys) != 0 {
				t.Fatalf("keys = %v, err = %v; want none", kids(keys), err)
			}
		})
	}
}

// The members of a JWK that decide whether the key verifies (RFC 7517 §4.2,
// RFC 8812 §3.2) reach didresolver: it does with use sig, not with use enc.
func TestKeys_KeepsTheJWKMembersDidresolverReads(t *testing.T) {
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	// Full-size coordinates (RFC 8812 §3.1); big.Int.Bytes drops leading zeros.
	x, y := priv.PubKey().X().FillBytes(make([]byte, 32)), priv.PubKey().Y().FillBytes(make([]byte, 32))
	p256 := p256VM(testDID, "k").PublicKeyJwk
	for _, tt := range []struct {
		crv, x, y, use string
		want           int
	}{
		{"secp256k1", base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y), "sig", 1},
		{"secp256k1", base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y), "enc", 0},
		{"P-256", p256.X, p256.Y, "sig", 1},
		{"P-256", p256.X, p256.Y, "enc", 0},
	} {
		t.Run(tt.crv+" "+tt.use, func(t *testing.T) {
			body := fmt.Sprintf(`{"id":%q,"verificationMethod":[{"id":"%s#k","type":"JsonWebKey2020","controller":%q,
				"publicKeyJwk":{"kty":"EC","crv":%q,"x":%q,"y":%q,"use":%q}}],"assertionMethod":["%s#k"]}`,
				testDID, testDID, testDID, tt.crv, tt.x, tt.y, tt.use, testDID)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer srv.Close()
			keys, err := keysOf(t, verificationmethod.NewHTTPResolver(srv.URL))
			if err != nil || len(keys) != tt.want {
				t.Fatalf("keys = %v, err = %v; want %d", kids(keys), err, tt.want)
			}
		})
	}
}

// A document with no methods has no key, as didresolver reads it; a provider
// that returns no document is ErrNoUsableKey.
func TestKeys_EmptyAndMissingDocuments(t *testing.T) {
	keys, err := keysOf(t, &staticResolver{docs: map[string]*verificationmethod.DIDDocument{testDID: {ID: testDID}}})
	if err != nil || len(keys) != 0 {
		t.Fatalf("empty document: keys = %v, err = %v; want none and no error", kids(keys), err)
	}
	if _, err := keysOf(t, nilDocResolver{}); !errors.Is(err, issuerkey.ErrNoUsableKey) {
		t.Fatalf("nil document: err = %v, want ErrNoUsableKey", err)
	}
}

// CID 1.0 §3.3, as didresolver and the VC routes (RequireController) apply
// it: a document whose id is not the DID asked for gives no key, even when
// its methods name that DID.
func TestDocumentOfAnotherDIDGivesNoKey(t *testing.T) {
	vm := p256VM(testDID, "key-1")
	doc := newDoc("did:example:other", []verificationmethod.VerificationMethodEntry{vm}, []string{testDID + "#key-1"})
	r, err := NewResolver(&staticResolver{docs: map[string]*verificationmethod.DIDDocument{testDID: doc}})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := r.Keys(context.Background(), testDID)
	if !errors.Is(err, issuerkey.ErrNoUsableKey) {
		t.Fatalf("keys = %d, err = %v; want ErrNoUsableKey", len(keys), err)
	}
}

// The SDK's StaticResolver says a DID it does not hold is not found, so the
// adapter gives ErrNoUsableKey, not a failed retrieval.
func TestKeys_StaticResolverMissIsNoUsableKey(t *testing.T) {
	r, err := NewResolver(verificationmethod.NewStaticResolver())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Keys(context.Background(), "did:example:missing"); !errors.Is(err, issuerkey.ErrNoUsableKey) {
		t.Fatalf("err = %v, want ErrNoUsableKey", err)
	}
}
