package verificationmethod

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"
)

// Add and ResolveDocument may run concurrently (vc.Verify fans out its checks
// in an errgroup); run under -race to catch an unguarded map.
func TestStaticResolver_ConcurrentAddAndResolve(t *testing.T) {
	r := NewStaticResolver(NewDIDDocument("did:example:seed"))

	const n = 50
	var wg sync.WaitGroup
	wg.Add(2 * n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			r.Add(NewDIDDocument(fmt.Sprintf("did:example:%d", i)))
		}(i)
		go func() {
			defer wg.Done()
			if _, err := r.ResolveDocument(context.Background(), "did:example:seed"); err != nil {
				t.Errorf("resolve seed: %v", err)
			}
		}()
	}
	wg.Wait()

	for i := 0; i < n; i++ {
		did := fmt.Sprintf("did:example:%d", i)
		if _, err := r.ResolveDocument(context.Background(), did); err != nil {
			t.Errorf("resolve %s after concurrent Add: %v", did, err)
		}
	}
}

func TestStaticResolver_AddIgnoresNilAndEmptyID(t *testing.T) {
	r := NewStaticResolver()
	r.Add(nil)
	r.Add(&DIDDocument{})
	if _, err := r.ResolveDocument(context.Background(), ""); err == nil {
		t.Fatal("expected empty-ID document not to be registered")
	}
}

func TestNewP256VM_RejectsBadKeys(t *testing.T) {
	if _, err := NewP256VM("did:example:x", "key-1", nil); err == nil {
		t.Fatal("nil key must be rejected")
	}
	if _, err := NewP256VM("did:example:x", "key-1", &ecdsa.PublicKey{}); err == nil {
		t.Fatal("empty key must be rejected")
	}
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := NewP256VM("did:example:x", "key-1", &k384.PublicKey); err == nil {
		t.Fatal("non-P-256 key must be rejected")
	}
	k256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	vm, err := NewP256VM("did:example:x", "key-1", &k256.PublicKey)
	if err != nil {
		t.Fatalf("P-256 key: %v", err)
	}
	if vm.ID != "did:example:x#key-1" || vm.PublicKeyJwk == nil || vm.PublicKeyJwk.Crv != "P-256" {
		t.Fatalf("unexpected vm: %+v", vm)
	}
}

// Both builders refuse a key that is not a point with ErrKeyNotPoint, before
// the P-256 check, so the caller sees the same cause as at the verifiers.
func TestNewP256VMs_KeyNotAPoint(t *testing.T) {
	g := elliptic.P256().Params()
	builders := map[string]func(string, string, *ecdsa.PublicKey) (VerificationMethodEntry, error){
		"NewP256VM":         NewP256VM,
		"NewP256MultikeyVM": NewP256MultikeyVM,
	}
	keys := map[string]*ecdsa.PublicKey{
		"zero value": {},
		"no Y":       {Curve: elliptic.P256(), X: g.Gx},
		"off curve":  {Curve: elliptic.P256(), X: g.Gx, Y: g.Gx},
		"Y plus p":   {Curve: elliptic.P256(), X: g.Gx, Y: new(big.Int).Add(g.Gy, g.P)},
	}
	for bname, build := range builders {
		for kname, key := range keys {
			if _, err := build("did:example:x", "key-1", key); !errors.Is(err, ErrKeyNotPoint) {
				t.Errorf("%s %s: err = %v, want ErrKeyNotPoint", bname, kname, err)
			}
		}
	}
}
