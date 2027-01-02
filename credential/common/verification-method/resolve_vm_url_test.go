package verificationmethod

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
)

func TestNormalizeVerificationMethodURL(t *testing.T) {
	const did = "did:pila:abc123"

	tests := []struct {
		name string
		did  string
		kid  string
		want string
	}{
		{
			name: "empty kid returns empty",
			did:  did,
			kid:  "",
			want: "",
		},
		{
			name: "full URL same DID returned as-is",
			did:  did,
			kid:  "did:pila:abc123#key-1",
			want: "did:pila:abc123#key-1",
		},
		{
			name: "full URL different DID returned as-is (caller's responsibility)",
			did:  did,
			kid:  "did:pila:other999#key-7",
			want: "did:pila:other999#key-7",
		},
		{
			name: "fragment-only prefixed with hash",
			did:  did,
			kid:  "#key-1",
			want: "did:pila:abc123#key-1",
		},
		{
			name: "bare fragment gets did and hash prepended",
			did:  did,
			kid:  "key-1",
			want: "did:pila:abc123#key-1",
		},
		{
			name: "bare fragment with numeric suffix",
			did:  did,
			kid:  "key-42",
			want: "did:pila:abc123#key-42",
		},
		{
			name: "did with web method",
			did:  "did:web:example.com:users:alice",
			kid:  "auth-key",
			want: "did:web:example.com:users:alice#auth-key",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NormalizeVerificationMethodURL(tt.did, tt.kid)
			if got != tt.want {
				t.Errorf("NormalizeVerificationMethodURL(%q, %q) = %q, want %q", tt.did, tt.kid, got, tt.want)
			}
		})
	}
}

// stubResolver is a minimal ResolverProvider for tests. doc or err is
// returned verbatim from ResolveDocument.
type stubResolver struct {
	doc *DIDDocument
	err error
}

func (s *stubResolver) ResolveDocument(_ context.Context, _ string) (*DIDDocument, error) {
	return s.doc, s.err
}

// Signing must refuse a revoked key even when the caller pins it: the verifier
// rejects anything created at or after the revocation.
func TestResolveSigningVM_RevokedKey(t *testing.T) {
	const did = "did:pila:abc123"
	revoked := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	secpVM := func(fragment string, revokedAt *time.Time) VerificationMethodEntry {
		return VerificationMethodEntry{
			ID:           did + "#" + fragment,
			Type:         "EcdsaSecp256k1VerificationKey2019",
			Controller:   did,
			PublicKeyHex: "0x04aa",
			Revoked:      revokedAt,
		}
	}

	doc := &DIDDocument{
		ID:                 did,
		VerificationMethod: []VerificationMethodEntry{secpVM("key-1", &revoked), secpVM("key-2", nil)},
		AssertionMethod:    []string{did + "#key-1", did + "#key-2"},
	}
	resolver := &stubResolver{doc: doc}

	t.Run("revoked kid rejected", func(t *testing.T) {
		_, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "key-1", resolver)
		if err == nil || !strings.Contains(err.Error(), "was revoked at") || !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("err = %v, want a revoked-key error wrapping ErrKeyRevoked", err)
		}
	})

	t.Run("active kid accepted", func(t *testing.T) {
		vm, url, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "key-2", resolver)
		if err != nil {
			t.Fatalf("ResolveSigningVM: %v", err)
		}
		if url != did+"#key-2" || vm.ID != url {
			t.Errorf("resolved %q, want %q", url, did+"#key-2")
		}
	})
}

// Selection must skip VMs whose key is of another kind, so a signer never binds
// its proof to a VM it cannot verify against.
func TestResolveVerificationMethodURLForKey_KindFilter(t *testing.T) {
	const did = "did:pila:abc123"

	doc := &DIDDocument{
		ID: did,
		VerificationMethod: []VerificationMethodEntry{
			{ID: did + "#key-1", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did, PublicKeyHex: "04aa"},
			{ID: did + "#key-2", Type: "JsonWebKey2020", Controller: did, PublicKeyJwk: &JWK{Kty: "EC", Crv: "P-256"}},
		},
		AssertionMethod: []string{did + "#key-1", did + "#key-2"},
	}

	tests := []struct {
		name     string
		kind     KeyKind
		resolver ResolverProvider
		want     string
		wantErr  bool
	}{
		{
			name:     "picks latest active VM matching the key kind",
			kind:     KeyP256,
			resolver: &stubResolver{doc: doc},
			want:     did + "#key-2",
		},
		{
			name:     "skips VMs of other kinds",
			kind:     KeySecp256k1,
			resolver: &stubResolver{doc: doc},
			want:     did + "#key-1",
		},
		{
			name:     "no matching kind returns error",
			kind:     KeyRSA,
			resolver: &stubResolver{doc: doc},
			wantErr:  true,
		},
		{
			name:     "nil resolver returns error",
			kind:     KeyP256,
			resolver: nil,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ResolveVerificationMethodURLForKey(context.Background(), did, "assertionMethod", tt.kind, tt.resolver)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ResolveVerificationMethodURLForKey() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Errorf("ResolveVerificationMethodURLForKey() = %q, want %q", got, tt.want)
			}
		})
	}
}

// With no kid pinned, signing uses the only VM when there is one, otherwise the
// latest active VM for the purpose.
func TestResolveSigningVM_DefaultSelection(t *testing.T) {
	const did = "did:pila:def"
	revoked := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	vm := func(fragment string, revokedAt *time.Time) VerificationMethodEntry {
		return VerificationMethodEntry{
			ID: did + "#" + fragment, Type: "EcdsaSecp256k1VerificationKey2019",
			Controller: did, PublicKeyHex: "0x04aa", Revoked: revokedAt,
		}
	}
	resolve := func(doc *DIDDocument) (string, error) {
		_, url, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "", &stubResolver{doc: doc})
		return url, err
	}

	t.Run("single VM is used", func(t *testing.T) {
		url, err := resolve(&DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("signing", nil)},
			AssertionMethod:    []string{did + "#signing"},
		})
		if err != nil || url != did+"#signing" {
			t.Fatalf("got %q, %v; want %q", url, err, did+"#signing")
		}
	})

	t.Run("latest active for purpose wins", func(t *testing.T) {
		url, err := resolve(&DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("key-3", nil), vm("key-1", nil), vm("key-2", nil)},
			AssertionMethod:    []string{did + "#key-1", did + "#key-2"},
			Authentication:     []string{did + "#key-3"},
		})
		if err != nil || url != did+"#key-2" {
			t.Fatalf("got %q, %v; want %q", url, err, did+"#key-2")
		}
	})

	t.Run("revoked latest is skipped", func(t *testing.T) {
		url, err := resolve(&DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("key-1", nil), vm("key-2", &revoked)},
			AssertionMethod:    []string{did + "#key-1", did + "#key-2"},
		})
		if err != nil || url != did+"#key-1" {
			t.Fatalf("got %q, %v; want %q", url, err, did+"#key-1")
		}
	})

	t.Run("all revoked", func(t *testing.T) {
		_, err := resolve(&DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("key-1", &revoked), vm("key-2", &revoked)},
			AssertionMethod:    []string{did + "#key-1", did + "#key-2"},
		})
		if err == nil || !strings.Contains(err.Error(), "no active verification method") {
			t.Fatalf("err = %v, want no-active-VM error", err)
		}
	})

	t.Run("single VM still checked for revocation and purpose", func(t *testing.T) {
		if _, err := resolve(&DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("key-1", &revoked)},
			AssertionMethod:    []string{did + "#key-1"},
		}); err == nil || !strings.Contains(err.Error(), "was revoked at") {
			t.Fatalf("err = %v, want a revoked-key error", err)
		}
		if _, err := resolve(&DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("key-1", nil)},
			Authentication:     []string{did + "#key-1"},
		}); err == nil {
			t.Fatal("want an error when the only VM is not granted assertionMethod")
		}
	})
}

// CID 1.0 §3.3: RequireController compares both doc.ID and vm.Controller with
// the DID extracted from the verification method URL, not with each other.
func TestRequireController(t *testing.T) {
	const did = "did:example:issuer"

	t.Run("matching doc id and controller pass", func(t *testing.T) {
		doc := &DIDDocument{ID: did}
		vm := &VerificationMethodEntry{ID: did + "#key-1", Controller: did}
		if err := RequireController(doc, vm); err != nil {
			t.Fatalf("RequireController: %v", err)
		}
	})

	t.Run("doc id differs from DID in vm URL", func(t *testing.T) {
		doc := &DIDDocument{ID: "did:example:other"}
		vm := &VerificationMethodEntry{ID: did + "#key-1", Controller: did}
		err := RequireController(doc, vm)
		if !errors.Is(err, ErrMethodNotFound) || !strings.Contains(err.Error(), "did:example:other") {
			t.Fatalf("err = %v, want doc.ID mismatch that wraps ErrMethodNotFound", err)
		}
	})

	t.Run("vm controller differs from DID in vm URL", func(t *testing.T) {
		doc := &DIDDocument{ID: did}
		vm := &VerificationMethodEntry{ID: did + "#key-1", Controller: "did:example:other"}
		err := RequireController(doc, vm)
		if !errors.Is(err, ErrMethodNotFound) || !strings.Contains(err.Error(), "controller") {
			t.Fatalf("err = %v, want controller mismatch that wraps ErrMethodNotFound", err)
		}
	})

	t.Run("both doc id and controller wrong but agree with each other", func(t *testing.T) {
		// Before the fix, this passed because the old code only compared
		// doc.ID with vm.Controller. Now both must match the DID in the URL.
		doc := &DIDDocument{ID: "did:example:other"}
		vm := &VerificationMethodEntry{ID: did + "#key-1", Controller: "did:example:other"}
		err := RequireController(doc, vm)
		if err == nil {
			t.Fatal("doc and controller agree but neither matches the DID in the VM URL; want an error")
		}
	})

	t.Run("vm URL without fragment", func(t *testing.T) {
		doc := &DIDDocument{ID: did}
		vm := &VerificationMethodEntry{ID: did, Controller: did}
		err := RequireController(doc, vm)
		if err == nil {
			t.Fatal("want an error for a VM URL without a fragment")
		}
	})

	t.Run("nil inputs", func(t *testing.T) {
		if err := RequireController(nil, &VerificationMethodEntry{}); err == nil {
			t.Fatal("want error for nil doc")
		}
		if err := RequireController(&DIDDocument{}, nil); err == nil {
			t.Fatal("want error for nil vm")
		}
	})
}

// A DID that cannot be resolved is quoted in the error, so a line break in it
// does not start a new line in the caller's log.
func TestResolveVM_QuotesTheDID(t *testing.T) {
	const did = "did:example:a\nlevel=info"
	_, err := ResolveVerificationMethodURLForKey(context.Background(), did, "assertionMethod", KeySecp256k1, NewStaticResolver())
	if err == nil || strings.Contains(err.Error(), "\n") {
		t.Errorf("ResolveVerificationMethodURLForKey: err = %q, want one line", err)
	}
	_, _, err = ResolveSigningVM(context.Background(), did, "assertionMethod", "", NewStaticResolver())
	if err == nil || strings.Contains(err.Error(), "\n") {
		t.Errorf("ResolveSigningVM: err = %q, want one line", err)
	}
}

// A provider that answers with the document of another DID gives no method
// URL for the DID asked, whatever the provider.
func TestResolveVMURLForKey_RefusesTheDocumentOfAnotherDID(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := NewP256VM("did:example:other", "key-1", &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	other := NewDIDDocument("did:example:other", vm)
	wrong := resolverFunc(func(context.Context, string) (*DIDDocument, error) { return other, nil })
	if url, err := ResolveVerificationMethodURLForKey(context.Background(), "did:example:issuer", "assertionMethod", KeyP256, wrong); err == nil {
		t.Fatalf("got %q for did:example:issuer from the document of did:example:other", url)
	}
}

// ResolveSigningVM, with no kid pinned, picks no method from the document of
// another DID.
func TestResolveSigningVM_RefusesTheDocumentOfAnotherDID(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vm, err := NewP256VM("did:example:other", "key-1", &priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	other := NewDIDDocument("did:example:other", vm)
	wrong := resolverFunc(func(context.Context, string) (*DIDDocument, error) { return other, nil })
	if _, id, err := ResolveSigningVM(context.Background(), "did:example:issuer", "assertionMethod", "", wrong); !errors.Is(err, ErrInvalidDocument) {
		t.Fatalf("got %q, err = %v, want ErrInvalidDocument", id, err)
	}
}

// A key revoked for keyCompromise refuses every signature at the verifier
// (requireNotRevokedAt), with or without a revoked time, so signing must not
// pick it or accept it when pinned.
func TestResolveSigningVM_HardReasonWithoutTime(t *testing.T) {
	const did = "did:pila:abc123"
	vm := func(fragment, reason string) VerificationMethodEntry {
		return VerificationMethodEntry{
			ID:               did + "#" + fragment,
			Type:             "EcdsaSecp256k1VerificationKey2019",
			Controller:       did,
			PublicKeyHex:     "0x04aa",
			RevocationReason: reason,
		}
	}

	t.Run("pinned", func(t *testing.T) {
		doc := &DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("key-1", ReasonKeyCompromise), vm("key-2", "")},
			AssertionMethod:    []string{did + "#key-1", did + "#key-2"},
		}
		_, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "key-1", &stubResolver{doc: doc})
		if !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("err = %v, want ErrKeyRevoked", err)
		}
	})

	t.Run("only key", func(t *testing.T) {
		doc := &DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("key-1", ReasonKeyCompromise)},
			AssertionMethod:    []string{did + "#key-1"},
		}
		_, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "", &stubResolver{doc: doc})
		if !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("err = %v, want ErrKeyRevoked", err)
		}
	})

	t.Run("unpinned skips it", func(t *testing.T) {
		doc := &DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("key-1", ""), vm("key-2", ReasonKeyCompromise)},
			AssertionMethod:    []string{did + "#key-1", did + "#key-2"},
		}
		_, url, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "", &stubResolver{doc: doc})
		if err != nil || url != did+"#key-1" {
			t.Fatalf("url, err = %q, %v; want %q", url, err, did+"#key-1")
		}
	})

	t.Run("every key compromised", func(t *testing.T) {
		doc := &DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("key-1", ReasonKeyCompromise), vm("key-2", ReasonKeyCompromise)},
			AssertionMethod:    []string{did + "#key-1", did + "#key-2"},
		}
		_, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "", &stubResolver{doc: doc})
		if !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("err = %v, want ErrKeyRevoked", err)
		}
	})

	t.Run("for key kind", func(t *testing.T) {
		doc := &DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("key-1", ""), vm("key-2", ReasonKeyCompromise)},
			AssertionMethod:    []string{did + "#key-1", did + "#key-2"},
		}
		url, err := ResolveVerificationMethodURLForKey(context.Background(), did, "assertionMethod", KeySecp256k1, &stubResolver{doc: doc})
		if err != nil || url != did+"#key-1" {
			t.Fatalf("url, err = %q, %v; want %q", url, err, did+"#key-1")
		}
		doc.VerificationMethod[0].RevocationReason = ReasonKeyCompromise
		if _, err := ResolveVerificationMethodURLForKey(context.Background(), did, "assertionMethod", KeySecp256k1, &stubResolver{doc: doc}); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("err = %v, want ErrKeyRevoked", err)
		}
	})

	t.Run("compromised with a revoked time", func(t *testing.T) {
		past := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		k1, k2 := vm("key-1", ReasonKeyCompromise), vm("key-2", ReasonKeyCompromise)
		k1.Revoked, k2.Revoked = &past, &past
		doc := &DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{k1, k2},
			AssertionMethod:    []string{did + "#key-1", did + "#key-2"},
		}
		if _, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "", &stubResolver{doc: doc}); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("ResolveSigningVM err = %v, want ErrKeyRevoked", err)
		}
		if _, err := ResolveVerificationMethodURLForKey(context.Background(), did, "assertionMethod", KeySecp256k1, &stubResolver{doc: doc}); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("ResolveVerificationMethodURLForKey err = %v, want ErrKeyRevoked", err)
		}
		doc.VerificationMethod = doc.VerificationMethod[:1]
		doc.AssertionMethod = doc.AssertionMethod[:1]
		if _, err := ResolveVerificationMethodURLForKey(context.Background(), did, "assertionMethod", KeySecp256k1, &stubResolver{doc: doc}); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("one key: ResolveVerificationMethodURLForKey err = %v, want ErrKeyRevoked", err)
		}
	})

	t.Run("SelectDefaultSigningVM refuses the only key", func(t *testing.T) {
		doc := &DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("key-1", ReasonKeyCompromise)},
			AssertionMethod:    []string{did + "#key-1"},
		}
		if got, err := SelectDefaultSigningVM(doc, "assertionMethod"); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("got %v, err = %v; want ErrKeyRevoked", got, err)
		}
	})

	t.Run("compromised and expired", func(t *testing.T) {
		past := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		k := vm("key-1", ReasonKeyCompromise)
		k.Revoked, k.Expires = &past, &past
		doc := &DIDDocument{ID: did, VerificationMethod: []VerificationMethodEntry{k}, AssertionMethod: []string{did + "#key-1"}}
		if _, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "key-1", &stubResolver{doc: doc}); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("err = %v, want ErrKeyRevoked", err)
		}
	})

	t.Run("soft reason without time still signs", func(t *testing.T) {
		doc := &DIDDocument{
			ID:                 did,
			VerificationMethod: []VerificationMethodEntry{vm("key-1", ""), vm("key-2", ReasonSuperseded)},
			AssertionMethod:    []string{did + "#key-1", did + "#key-2"},
		}
		_, url, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "", &stubResolver{doc: doc})
		if err != nil || url != did+"#key-2" {
			t.Fatalf("url, err = %q, %v; want %q", url, err, did+"#key-2")
		}
	})
}

func TestDIDFromVerificationMethodURL(t *testing.T) {
	for url, want := range map[string]string{
		"did:nda:0xabc#key-1":       "did:nda:0xabc",
		"did:example:issuer#a#b":    "did:example:issuer",
		"did:nda:0xabc":             "",
		"":                          "",
		"#key-1":                    "",
		"0x02b4632d":                "",
		"https://issuer.example/#1": "",
	} {
		did, err := DIDFromVerificationMethodURL(url)
		if did != want || (err == nil) != (want != "") || (err != nil && !errors.Is(err, ErrMethodNotFound)) {
			t.Errorf("%q: %q, %v, want %q", url, did, err, want)
		}
	}
}

type countingResolver struct {
	inner ResolverProvider
	dids  []string
}

func (r *countingResolver) ResolveDocument(ctx context.Context, did string) (*DIDDocument, error) {
	r.dids = append(r.dids, did)
	return r.inner.ResolveDocument(ctx, did)
}

// What the pinned kid names decides which DID is resolved, and a kid that names
// no key is refused before any is.
func TestResolveSigningVM_TheDIDResolvedForAPinnedKid(t *testing.T) {
	const did = "did:example:issuer"
	key := NewSecp256k1VM(did, "key-1", "04e962c45627a43f3bec0af18c6c780ddbacceb8275b5204d494bc2cc44dc96d9805e64ee5ffeb6d05ed37284636c7cf6bfbaaa0d131f950cecc43110ac5510cad")
	odd := key
	odd.ID = did + "#frag#key-1"

	for _, tc := range []struct {
		name, did, kid, resolved string
		want                     error
	}{
		{"relative", did, "key-1", did, nil},
		{"absolute", "did:example:other", did + "#key-1", did, nil},
		{"absolute, no fragment", did, did, did, ErrMethodNotFound},
		{"an issuer with a fragment", did + "#frag", "key-1", did, nil},
		{"an issuer that is no DID", "https://issuer.example", "key-1", "https://issuer.example", ErrDIDNotFound},
	} {
		r := &countingResolver{inner: NewStaticResolver(NewDIDDocument(did, key, odd))}
		_, _, err := ResolveSigningVM(context.Background(), tc.did, "assertionMethod", tc.kid, r)
		if !errors.Is(err, tc.want) || strings.Join(r.dids, " ") != tc.resolved {
			t.Errorf("%s: err = %v after resolving %q, want %v after %q", tc.name, err, r.dids, tc.want, tc.resolved)
		}
	}
}

// CID 1.0 §3.3 reads the document from the method's own id. An id without a
// fragment, the form of the kid in VC-JOSE-COSE §4.2, names none, so its
// controller alone ties it to the document; the id of the document names no key.
func TestRequireController_AnyURL(t *testing.T) {
	for _, doc := range []string{"did:example:issuer", "https://university.example/issuers/565049"} {
		for _, tc := range []struct {
			id, controller string
			ok             bool
		}{
			{doc + "#key-1", doc, true},
			{"#key-1", doc, true},
			{doc + "/keys/1", doc, true},
			{"key-1", doc, true}, // relative: a path under the document's URL
			{doc + "#key-1", "https://b.example/7", false},
			{"https://b.example/7#key-1", "https://b.example/7", false},
			{"https://b.example/7#key-1", doc, false},
			{doc + "/keys/1", "https://b.example/7", false},
			{doc + "/keys/1", "", false},
		} {
			if err := RequireController(&DIDDocument{ID: doc}, &VerificationMethodEntry{ID: tc.id, Controller: tc.controller}); (err == nil) != tc.ok {
				t.Errorf("document %s, method %s, controller %q: err = %v, want ok %v", doc, tc.id, tc.controller, err, tc.ok)
			}
		}
		for _, id := range []string{doc, ""} {
			if err := RequireController(&DIDDocument{ID: doc}, &VerificationMethodEntry{ID: id, Controller: doc}); !errors.Is(err, ErrMethodNotFound) {
				t.Errorf("document %s, method %q: err = %v, want ErrMethodNotFound", doc, id, err)
			}
		}
	}
}

func TestNormalizeVerificationMethodURL_AnyURL(t *testing.T) {
	const did, web = "did:example:issuer", "https://b.example/7"
	for kid, want := range map[string]string{
		"":             "",
		"key-1":        did + "#key-1",
		"#key-1":       did + "#key-1",
		"urn:key:1":    did + "#urn:key:1",
		did + "#key-1": did + "#key-1",
		web + "#key-1": web + "#key-1",
		web + "/keys":  web + "/keys",
		"urn:b:7#k":    "urn:b:7#k",
	} {
		if got := NormalizeVerificationMethodURL(did, kid); got != want {
			t.Errorf("kid %q: %q, want %q", kid, got, want)
		}
	}
}

// The default of a document that holds methods without a fragment, which sign tokens
// only. They sign when no other can: beside a method with a fragment that can sign, the
// pick is the one of the same document without them, also when its key is reported lost.
// But JOSE and COSE take a JsonWebKey first, whatever its id: VC-JOSE-COSE §4.2, "The value
// of the type property of the verification method MUST be JsonWebKey". Of an https signer,
// and under an id without a fragment, they take nothing else.
func TestSelectDefaultSigningVM_IDsWithoutAFragment(t *testing.T) {
	for _, did := range []string{"did:example:issuer", "https://university.example/issuers/565049"} {
		vm := func(id string, key int, change func(*VerificationMethodEntry)) VerificationMethodEntry {
			k, err := ethcrypto.ToECDSA(bytes.Repeat([]byte{byte(key)}, 32))
			if err != nil {
				t.Fatal(err)
			}
			m := NewSecp256k1VM(did, "x", hex.EncodeToString(ethcrypto.CompressPubkey(&k.PublicKey)))
			m.ID = did + id
			if change != nil {
				change(&m)
			}
			return m
		}
		jwk := func(m *VerificationMethodEntry) {
			pub, err := ECPubFromVM(m)
			if err != nil {
				t.Fatal(err)
			}
			point, err := eckey.UncompressedBytes(pub) // 0x04, x, y (SEC 1 §2.3.3)
			if err != nil {
				t.Fatal(err)
			}
			b64 := base64.RawURLEncoding.EncodeToString
			m.Type, m.PublicKeyHex = "JsonWebKey", ""
			m.PublicKeyJwk = &JWK{Kty: "EC", Crv: "secp256k1", X: b64(point[1:33]), Y: b64(point[33:])}
		}
		rsa := func(m *VerificationMethodEntry) {
			m.Type, m.PublicKeyHex, m.PublicKeyJwk = "JsonWebKey", "", &JWK{Kty: "RSA"}
		}
		besideRSA := func(m *VerificationMethodEntry) { m.PublicKeyJwk = &JWK{Kty: "RSA"} }
		elsewhere := func(m *VerificationMethodEntry) { m.Controller = "did:example:other" }
		// Only a document built in Go can hold two key members; its key signs under publicKeyHex.
		two := func(m *VerificationMethodEntry) { m.PublicKeyJwk = &JWK{Kty: "EC", Crv: "secp256k1"} }
		three := func(m *VerificationMethodEntry) { two(m); m.PublicKeyMultibase = "z1" }
		// A key on each curve: the JWK is the base point of P-256 (FIPS 186-5, SP 800-186 §3.2.1.3).
		curves := func(m *VerificationMethodEntry) {
			m.PublicKeyJwk = &JWK{Kty: "EC", Crv: "P-256", X: "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY", Y: "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}
		}
		lost := func(m *VerificationMethodEntry) { m.RevocationReason = "keyCompromise" }
		for name, tc := range map[string]struct {
			vms             []VerificationMethodEntry
			json, jose, web string // web is jose of an https signer, "" the same; "-": no method can sign
		}{
			"beside one with a fragment":               {[]VerificationMethodEntry{vm("/keys/1", 1, nil), vm("#sig", 2, nil)}, "#sig", "#sig", "-"},
			"after one with a fragment":                {[]VerificationMethodEntry{vm("#sig", 2, nil), vm("/keys/1", 1, nil)}, "#sig", "#sig", "-"},
			"beside an RSA key":                        {[]VerificationMethodEntry{vm("/keys/1", 1, nil), vm("#key-2", 2, rsa)}, "/keys/1", "-", "-"},
			"beside a key of another controller":       {[]VerificationMethodEntry{vm("/keys/1", 1, nil), vm("#key-5", 2, elsewhere)}, "/keys/1", "-", "-"},
			"beside a lost key":                        {[]VerificationMethodEntry{vm("/keys/1", 1, nil), vm("/keys/2", 2, nil), vm("#old", 2, lost)}, "/keys/1", "-", "-"},
			"beside a lost JsonWebKey":                 {[]VerificationMethodEntry{vm("/keys/1", 1, nil), vm("/keys/2", 2, jwk), vm("#old", 2, lost)}, "/keys/1", "/keys/2", ""},
			"beside a lost key with a fragment":        {[]VerificationMethodEntry{vm("/keys/1", 1, nil), vm("#key-2", 2, nil), vm("#old", 2, lost)}, "#key-2", "#key-2", "-"},
			"beside a lost JsonWebKey, fragment":       {[]VerificationMethodEntry{vm("/keys/1", 1, nil), vm("#key-2", 2, jwk), vm("/keys/old", 2, lost)}, "#key-2", "#key-2", ""},
			"lost, beside one with a fragment":         {[]VerificationMethodEntry{vm("/keys/1", 1, nil), vm("#key-2", 2, nil), vm("#old", 1, lost)}, "#key-2", "#key-2", "-"},
			"beside two key members, fragment":         {[]VerificationMethodEntry{vm("#key-1", 2, two), vm("/keys/1", 1, nil)}, "#key-1", "#key-1", "-"},
			"beside two, lost":                         {[]VerificationMethodEntry{vm("#key-1", 2, two), vm("/keys/1", 1, nil), vm("#old", 2, lost)}, "#key-1", "#key-1", "-"},
			"beside two, both lost":                    {[]VerificationMethodEntry{vm("#key-1", 1, two), vm("/keys/1", 1, nil), vm("#old", 1, lost)}, "#key-1", "#key-1", "-"},
			"beside two, a lower id":                   {[]VerificationMethodEntry{vm("#sig", 2, two), vm("/keys/1", 1, nil)}, "#sig", "#sig", "-"},
			"beside three key members":                 {[]VerificationMethodEntry{vm("#key-1", 2, three), vm("/keys/1", 1, nil)}, "#key-1", "#key-1", "-"},
			"two key members beside an RSA key":        {[]VerificationMethodEntry{vm("/keys/1", 1, two), vm("#sig", 2, rsa)}, "/keys/1", "-", "-"},
			"beside a key with an RSA member":          {[]VerificationMethodEntry{vm("#key-1", 2, besideRSA), vm("/keys/1", 1, nil)}, "/keys/1", "-", "-"},
			"two key members in both":                  {[]VerificationMethodEntry{vm("/keys/1", 1, two), vm("#sig", 2, two)}, "#sig", "#sig", "-"},
			"two key members, no fragment":             {[]VerificationMethodEntry{vm("/keys/1", 1, nil), vm("/keys/2", 2, two)}, "/keys/1", "-", "-"},
			"a JsonWebKey and a later other form":      {[]VerificationMethodEntry{vm("/keys/1", 1, jwk), vm("/keys/2", 2, nil)}, "/keys/2", "/keys/1", ""},
			"a JsonWebKey beside a fragment":           {[]VerificationMethodEntry{vm("#sig", 2, nil), vm("/keys/1", 1, jwk)}, "#sig", "/keys/1", ""},
			"a JsonWebKey of the key of a fragment":    {[]VerificationMethodEntry{vm("#sig", 1, nil), vm("/keys/1", 1, jwk)}, "#sig", "/keys/1", ""},
			"a JsonWebKey beside one with a fragment":  {[]VerificationMethodEntry{vm("/keys/1", 1, jwk), vm("#sig", 2, jwk)}, "#sig", "#sig", ""},
			"a JsonWebKey beside a lost one, fragment": {[]VerificationMethodEntry{vm("/keys/1", 1, jwk), vm("#key-2", 2, jwk), vm("#old", 2, lost)}, "#key-2", "/keys/1", ""},
			"a lost JsonWebKey beside a fragment":      {[]VerificationMethodEntry{vm("/keys/1", 1, jwk), vm("#sig", 2, nil), vm("#old", 1, lost)}, "#sig", "#sig", "/keys/1"},
			"a JsonWebKey beside two key members":      {[]VerificationMethodEntry{vm("/keys/1", 1, jwk), vm("#key-1", 2, two)}, "#key-1", "/keys/1", ""},
			"lost, beside a key on each curve":         {[]VerificationMethodEntry{vm("/keys/1", 1, nil), vm("#key-2", 2, curves), vm("#key-3", 3, nil), vm("#old", 3, lost)}, "#key-3", "#key-3", "-"},
			"lost, and no other key":                   {[]VerificationMethodEntry{vm("/keys/1", 1, nil), vm("#old", 1, lost)}, "/keys/1", "-", "-"},
			"a JsonWebKey beside an RSA key":           {[]VerificationMethodEntry{vm("/keys/1", 1, jwk), vm("#key-2", 2, rsa)}, "/keys/1", "/keys/1", ""},
			"a JsonWebKey of a later key, fragments":   {[]VerificationMethodEntry{vm("#key-1", 1, jwk), vm("#key-2", 1, nil)}, "#key-2", "#key-1", ""},
			"a lost JsonWebKey, and no other key":      {[]VerificationMethodEntry{vm("/keys/1", 1, jwk), vm("#old", 1, lost)}, "/keys/1", "/keys/1", ""},
		} {
			doc := NewDIDDocument(did, tc.vms...)
			if tc.web != "" && !strings.HasPrefix(did, "did:") {
				tc.jose = tc.web
			}
			for i, choose := range []func(*DIDDocument, string) (*VerificationMethodEntry, error){SelectDefaultSigningVM, SelectDefaultJOSESigningVM} {
				want := did + []string{tc.json, tc.jose}[i]
				if tc.jose == "-" && i == 1 {
					got, err := choose(doc, "assertionMethod")
					if err != nil || requireTokenKey(did, got) == nil && len(signableVMs(doc, []*VerificationMethodEntry{got}, 3)) > 0 {
						t.Errorf("%s of %s, JOSE: picked %v, %v, want one that cannot sign", name, did, got, err)
					}
					continue
				}
				if got, err := choose(doc, "assertionMethod"); err != nil || got.ID != want {
					t.Errorf("%s of %s, JOSE %v: picked %v, %v, want %s", name, did, i == 1, got, err, want)
				}
				if !strings.Contains(want, "#") {
					continue
				}
				named := NewDIDDocument(did, slices.DeleteFunc(slices.Clone(tc.vms), func(m VerificationMethodEntry) bool { return !strings.Contains(m.ID, "#") })...)
				if got, err := choose(named, "assertionMethod"); err != nil || got.ID != want {
					t.Errorf("%s of %s, JOSE %v, without the ids that have no fragment: picked %v, %v, want %s", name, did, i == 1, got, err, want)
				}
			}
		}

		// The key under an id without a fragment does not hide its JsonWebKey, the latest one.
		doc := NewDIDDocument(did, vm("/keys/1", 1, nil), vm("#key-1", 2, nil), vm("#key-2", 1, jwk))
		if got, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod"); err != nil || got.ID != did+"#key-2" {
			t.Errorf("latest of %s: %v, %v, want #key-2", did, got, err)
		}
	}
}

func testSigningJWK(t *testing.T, owner string) VerificationMethodEntry {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewP256VM(owner, "key-1", &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	m.Type = "JsonWebKey"
	return m
}

func TestSelectorsRejectAmbiguousPath(t *testing.T) {
	const did, purpose = "did:example:issuer", "assertionMethod"
	segment, other := testSigningJWK(t, did), testSigningJWK(t, did)
	segment.ID, other.ID = "key-1", did+"/key-1"
	same := segment
	same.ID = other.ID

	for _, tc := range []struct {
		name          string
		first, second VerificationMethodEntry
		want          error
	}{
		{"same key", segment, same, nil},
		{"different keys", segment, other, ErrInvalidDocument},
		{"different keys reversed", other, segment, ErrInvalidDocument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := NewDIDDocument(did, tc.first, tc.second)
			doc.AssertionMethod = []string{segment.ID}
			check := func(name string, vm *VerificationMethodEntry, err error) {
				t.Helper()
				if !errors.Is(err, tc.want) {
					t.Errorf("%s: got %v, want %v", name, err, tc.want)
				} else if err == nil && (vm == nil || vm.ID != other.ID) {
					t.Errorf("%s: expected method %q", name, other.ID)
				} else if err != nil && vm != nil {
					t.Errorf("%s: returned a method on error", name)
				}
			}
			vm, err := SelectVMForPurpose(doc, purpose, "")
			check("empty kid", vm, err)
			vm, err = SelectVMForPurpose(doc, purpose, other.ID)
			check("full pin", vm, err)
			vm, err = SelectLatestActiveVMForPurpose(doc, purpose)
			check("latest", vm, err)
			vm, err = SelectLatestActiveVMForKey(doc, purpose, KeyP256)
			check("latest P-256", vm, err)
			vm, err = SelectDefaultSigningVM(doc, purpose)
			check("default", vm, err)
			vm, err = SelectDefaultJOSESigningVM(doc, purpose)
			check("JOSE", vm, err)
			url, err := ResolveVerificationMethodURLForKey(context.Background(), did, purpose, KeyP256, NewStaticResolver(doc))
			wantURL := other.ID
			if tc.want != nil {
				wantURL = ""
			}
			if !errors.Is(err, tc.want) || url != wantURL {
				t.Errorf("P-256 lookup returned %q, %v, want %q, %v", url, err, wantURL, tc.want)
			}
		})
	}
}

func TestResolveJOSESigningVM_OpaquePin(t *testing.T) {
	const owner, pin, purpose = "https://holder.example/1", "urn:example:key:1", "authentication"
	absolute := testSigningJWK(t, owner)
	absolute.ID = pin
	fragment := absolute
	fragment.ID = owner + "#" + pin
	revoked := fragment
	past := time.Now().Add(-time.Hour)
	revoked.Revoked = &past
	dangling := NewDIDDocument(owner, absolute)
	dangling.Authentication = append(dangling.Authentication, "#"+pin)
	unauthorized := NewDIDDocument(owner, fragment, absolute)
	unauthorized.Authentication = []string{pin}
	// A signer with a fragment can resolve a different document for its fragment pin.
	// That document cannot supply the signer's fragmentless ID.
	didKey := absolute
	didKey.Controller = "did:example:issuer"
	resolver := NewStaticResolver(NewDIDDocument(didKey.Controller, didKey))
	if _, _, err := ResolveJOSESigningVM(t.Context(), didKey.Controller+"#part", purpose, pin, resolver); !errors.Is(err, ErrMethodNotFound) {
		t.Errorf("URN from a different document: %v, want ErrMethodNotFound", err)
	}

	for _, tc := range []struct {
		name, pin  string
		doc        *DIDDocument
		want       string
		signingErr error
	}{
		{"absolute only", pin, NewDIDDocument(owner, absolute), pin, nil},
		{"explicit fragment absent", "#" + pin, NewDIDDocument(owner, absolute), "", ErrMethodNotFound},
		{"both IDs", pin, NewDIDDocument(owner, absolute, fragment), fragment.ID, nil},
		{"revoked fragment", pin, NewDIDDocument(owner, absolute, revoked), fragment.ID, ErrKeyRevoked},
		{"unresolved fragment", pin, dangling, "", ErrMethodNotFound},
		{"unauthorized fragment", pin, unauthorized, fragment.ID, ErrMethodNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vm, err := SelectVMForPurpose(tc.doc, purpose, tc.pin)
			if tc.want == "" {
				if !errors.Is(err, ErrMethodNotFound) {
					t.Errorf("selection error = %v, want ErrMethodNotFound", err)
				}
			} else if err != nil || vm.ID != tc.want {
				t.Errorf("selected %v, %v, want %s", vm, err, tc.want)
			}
			r := &countingResolver{inner: NewStaticResolver(tc.doc)}
			_, id, err := ResolveJOSESigningVM(t.Context(), owner, purpose, tc.pin, r)
			if !errors.Is(err, tc.signingErr) || err == nil && id != tc.want || !slices.Equal(r.dids, []string{owner}) {
				t.Errorf("signing id %q, err %v, lookups %v, want %q, %v and one holder lookup", id, err, r.dids, tc.want, tc.signingErr)
			}
		})
	}
}

// CID 1.0 §3.3 step 1. Keep the key valid so only the URL can cause a refusal.
func TestResolveJOSESigningVM_InvalidURL(t *testing.T) {
	const did = "https://university.example/issuers/565049"
	method := testSigningJWK(t, did)
	const valid = "https://keys.example:443/1"
	for _, url := range []string{valid, "https://", "https://keys.example:bad/1", "https://keys.example:bad/1#key-1"} {
		method.ID = url
		for _, pin := range []string{url, ""} {
			r := &countingResolver{inner: NewStaticResolver(NewDIDDocument(did, method))}
			_, id, err := ResolveJOSESigningVM(t.Context(), did, "assertionMethod", pin, r)
			if url == valid {
				if err != nil || id != valid {
					t.Errorf("pin %q: got %q, %v, want %s", pin, id, err, valid)
				}
			} else if !errors.Is(err, ErrMethodNotFound) || pin != "" && len(r.dids) != 0 {
				t.Errorf("method %s, pin %q: err = %v after resolving %q", url, pin, err, r.dids)
			}
		}
	}
}

// A fragment that holds "://" is read as a full URL; the URL the error names signs.
func TestResolveSigningVM_FragmentThatReadsAsAURL(t *testing.T) {
	const did, fragment = "did:example:issuer", "awskms://key/1"
	key := NewSecp256k1VM(did, fragment, "04e962c45627a43f3bec0af18c6c780ddbacceb8275b5204d494bc2cc44dc96d9805e64ee5ffeb6d05ed37284636c7cf6bfbaaa0d131f950cecc43110ac5510cad")
	resolver := NewStaticResolver(NewDIDDocument(did, key))
	_, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", fragment, resolver)
	if want := strconv.Quote(did + "#" + fragment); !errors.Is(err, ErrMethodNotFound) || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want ErrMethodNotFound that names %s", err, want)
	}
	for _, pin := range []string{did + "#" + fragment, "#" + fragment} {
		if _, url, err := ResolveSigningVM(context.Background(), did, "assertionMethod", pin, resolver); err != nil || url != did+"#"+fragment {
			t.Errorf("pin %s: %s, %v", pin, url, err)
		}
	}
	// A pin that has a "#" already says where its fragment starts.
	const site = "https://i.example/1"
	resolver = NewStaticResolver(NewDIDDocument(did, key), &DIDDocument{ID: site})
	for _, pin := range []string{
		site + "#key-9", site + "#https://key/9", did + "#key-9", did + "#awskms://key/9", "#key-9", "#awskms://key/9",
	} {
		_, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", pin, resolver)
		if !errors.Is(err, ErrMethodNotFound) || strings.Contains(err.Error(), "fragment pin") {
			t.Errorf("pin %s: err = %v, want ErrMethodNotFound without another pin", pin, err)
		}
	}
}

// A method whose id is a relative path signs under the URL the id comes to, which is
// the kid a verifier looks up; a pin of the same letters still means the fragment.
func TestResolveSigningVM_RelativePathID(t *testing.T) {
	for did, want := range map[string]string{"did:example:issuer": "did:example:issuer/key-1", "https://i.example/a/1": "https://i.example/a/key-1"} {
		key := NewSecp256k1VM(did, "x", "04e962c45627a43f3bec0af18c6c780ddbacceb8275b5204d494bc2cc44dc96d9805e64ee5ffeb6d05ed37284636c7cf6bfbaaa0d131f950cecc43110ac5510cad")
		key.ID = "key-1"
		resolver := NewStaticResolver(NewDIDDocument(did, key))
		if _, url, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "", resolver); err != nil || url != want {
			t.Errorf("%s, no pin: %s, %v; want %s", did, url, err, want)
		}
		if _, _, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "key-1", resolver); !errors.Is(err, ErrMethodNotFound) {
			t.Errorf("%s, pin key-1: err = %v, want ErrMethodNotFound", did, err)
		}
	}
}

// A backslash in the base can change the directory a URL parser would use.
// Do not sign with a method URL derived from that ambiguous path.
func TestResolveSigningVM_BackslashInBase(t *testing.T) {
	for _, id := range []string{`https://a/b/c\d`, `https://a/b\..\c\d`} {
		key := testSigningJWK(t, id)
		key.ID = "key-1"
		resolver := NewStaticResolver(NewDIDDocument(id, key))
		vm, url, err := ResolveSigningVM(t.Context(), id, "assertionMethod", "", resolver)
		if vm != nil || url != "" || !errors.Is(err, ErrMethodNotFound) {
			t.Errorf("base %q: got %q, %v, want ErrMethodNotFound", id, url, err)
		}
	}
}

// Without a pin a method is not chosen when another one, unequal, has the same URL by a
// path: Verify refuses that id. Two equal ones are one method.
func TestResolveSigningVM_TwoMethodsUnderOneURL(t *testing.T) {
	const did, url = "did:example:issuer", "did:example:issuer/key-1"
	segment := NewSecp256k1VM(did, "x", "04e962c45627a43f3bec0af18c6c780ddbacceb8275b5204d494bc2cc44dc96d9805e64ee5ffeb6d05ed37284636c7cf6bfbaaa0d131f950cecc43110ac5510cad")
	full := segment
	other := NewSecp256k1VM(did, "x", "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798") // the generator of the curve
	segment.ID, full.ID, other.ID = "key-1", url, url
	for name, tc := range map[string]struct {
		methods []VerificationMethodEntry
		want    error
	}{
		"one key":               {[]VerificationMethodEntry{segment, full}, nil},
		"two keys":              {[]VerificationMethodEntry{segment, other}, ErrInvalidDocument},
		"two keys, other order": {[]VerificationMethodEntry{other, segment}, ErrInvalidDocument},
	} {
		_, got, err := ResolveSigningVM(context.Background(), did, "assertionMethod", "", NewStaticResolver(NewDIDDocument(did, tc.methods...)))
		if !errors.Is(err, tc.want) || tc.want == nil && got != url {
			t.Errorf("%s: %s, %v; want %v", name, got, err, tc.want)
		}
	}
}

func TestFindVerificationMethod_PathAliasesInAnyOrder(t *testing.T) {
	const did, url = "did:example:issuer", "did:example:issuer/key-1"
	segment, other := testSigningJWK(t, did), testSigningJWK(t, did)
	segment.ID, other.ID = "key-1", url
	full := segment
	full.ID = url
	for _, entries := range [][]VerificationMethodEntry{
		{segment, full, other}, {segment, other, full},
		{full, segment, other}, {other, segment, full},
		{full, other, segment}, {other, full, segment},
	} {
		if vm, err := FindVerificationMethod(NewDIDDocument(did, entries...), url); vm != nil || !errors.Is(err, ErrInvalidDocument) {
			t.Errorf("ids %s, %s, %s: got %v, %v", entries[0].ID, entries[1].ID, entries[2].ID, vm, err)
		}
	}
}

func TestFindVerificationMethod_FragmentDocumentID(t *testing.T) {
	doc := NewDIDDocument("#owner", VerificationMethodEntry{ID: "#owner#k"})
	if vm, err := FindVerificationMethod(doc, "#k"); vm != nil || !errors.Is(err, ErrMethodNotFound) {
		t.Errorf("got %v, %v, want ErrMethodNotFound", vm, err)
	}
}

func TestResolveSigningVM_EmptyMethodID(t *testing.T) {
	const did = "did:example:issuer"
	key := testSigningJWK(t, did)
	key.ID = ""
	resolver := NewStaticResolver(NewDIDDocument(did, key))
	type resolveFunc func(context.Context, string, string, string, ResolverProvider) (*VerificationMethodEntry, string, error)
	for name, resolve := range map[string]resolveFunc{"default": ResolveSigningVM, "JOSE": ResolveJOSESigningVM} {
		if vm, url, err := resolve(t.Context(), did, "assertionMethod", "", resolver); vm != nil || url != "" || !errors.Is(err, ErrMethodNotFound) {
			t.Errorf("%s: got %v, %q, %v, want ErrMethodNotFound", name, vm, url, err)
		}
	}
}

func TestSigningPinDistinguishesFragmentAndPath(t *testing.T) {
	const did, purpose = "did:example:issuer", "assertionMethod"
	fragment, path := testSigningJWK(t, did), testSigningJWK(t, did)
	path.ID = "key-1"
	doc := NewDIDDocument(did, path, fragment)
	for pin, want := range map[string]string{"key-1": did + "#key-1", did + "/key-1": did + "/key-1"} {
		if vm, err := SelectVMForPurpose(doc, purpose, pin); err != nil || vm.ID != want {
			t.Errorf("pin %q: %v, %v", pin, vm, err)
		}
		if _, url, err := ResolveSigningVM(t.Context(), did, purpose, pin, NewStaticResolver(doc)); err != nil || url != want {
			t.Errorf("sign with %q: %s, %v", pin, url, err)
		}
	}
}
