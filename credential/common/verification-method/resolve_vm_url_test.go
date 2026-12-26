package verificationmethod

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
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
		if err == nil || !strings.Contains(err.Error(), "did:example:other") {
			t.Fatalf("err = %v, want doc.ID mismatch error", err)
		}
	})

	t.Run("vm controller differs from DID in vm URL", func(t *testing.T) {
		doc := &DIDDocument{ID: did}
		vm := &VerificationMethodEntry{ID: did + "#key-1", Controller: "did:example:other"}
		err := RequireController(doc, vm)
		if err == nil || !strings.Contains(err.Error(), "controller") {
			t.Fatalf("err = %v, want controller mismatch error", err)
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
		{"absolute, no fragment", did, did, "", ErrMethodNotFound},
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

// CID 1.0 §3.3 reads the DID from the method's own id: one without a fragment
// names no key, though the document lists it.
func TestRequireController_AMethodIDWithoutAFragment(t *testing.T) {
	const did = "did:example:issuer"
	err := RequireController(&DIDDocument{ID: did}, &VerificationMethodEntry{ID: did, Controller: did})
	if !errors.Is(err, ErrMethodNotFound) {
		t.Errorf("err = %v, want ErrMethodNotFound", err)
	}
}
