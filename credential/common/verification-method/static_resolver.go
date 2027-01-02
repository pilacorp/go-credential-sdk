package verificationmethod

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
	"sync"

	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// StaticResolver is an in-memory ResolverProvider backed by a fixed set of DID
// documents. It does no I/O, so it is ideal for tests and offline use — for
// example to verify credentials signed with key types the production DID
// resolver does not yet publish (RSA, P-256). Safe for concurrent use: Add
// may run alongside ResolveDocument.
type StaticResolver struct {
	mu   sync.RWMutex
	docs map[string]*DIDDocument
}

// NewStaticResolver builds a StaticResolver from the given documents, keyed by
// each document's ID.
func NewStaticResolver(docs ...*DIDDocument) *StaticResolver {
	r := &StaticResolver{docs: make(map[string]*DIDDocument, len(docs))}
	for _, d := range docs {
		r.Add(d)
	}
	return r
}

// Add registers (or replaces) a DID document, keyed by its ID.
func (r *StaticResolver) Add(doc *DIDDocument) {
	if doc == nil || doc.ID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.docs[doc.ID] = doc
}

// ResolveDocument returns the registered document for did, or an error
// wrapping ErrDIDNotFound if none: the set is fixed, so a DID missing from it
// does not exist for this resolver, as a 404 says for HTTPResolver.
func (r *StaticResolver) ResolveDocument(_ context.Context, did string) (*DIDDocument, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: the DID resolver is nil", jose.ErrInvalidArgument)
	}
	r.mu.RLock()
	doc, ok := r.docs[did]
	r.mu.RUnlock()
	if ok {
		return doc, nil
	}
	return nil, fmt.Errorf("static resolver: unknown did %q: %w", errtext.Clip(did), ErrDIDNotFound)
}

// NewDIDDocument builds a DID document exposing vms, listing every VM under
// both assertionMethod and authentication.
func NewDIDDocument(did string, vms ...VerificationMethodEntry) *DIDDocument {
	ids := make([]string, len(vms))
	for i := range vms {
		ids[i] = vms[i].ID
	}
	return &DIDDocument{
		ID:                 did,
		VerificationMethod: vms,
		AssertionMethod:    ids,
		Authentication:     ids,
	}
}

// NewSecp256k1VM builds an EcdsaSecp256k1VerificationKey2019 verification method
// from an uncompressed public key hex (0x04||X||Y). Used by ecdsa-rdfc-2019.
func NewSecp256k1VM(did, fragment, pubKeyHex string) VerificationMethodEntry {
	return VerificationMethodEntry{
		ID:           did + "#" + fragment,
		Type:         "EcdsaSecp256k1VerificationKey2019",
		Controller:   did,
		PublicKeyHex: pubKeyHex,
	}
}

// NewRSAVM builds a JsonWebKey2020 verification method from an RSA public key.
// Used by JsonWebSignature2020.
func NewRSAVM(did, fragment string, pub *rsa.PublicKey) VerificationMethodEntry {
	return VerificationMethodEntry{
		ID:         did + "#" + fragment,
		Type:       "JsonWebKey2020",
		Controller: did,
		PublicKeyJwk: &JWK{
			Kty: "RSA",
			N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		},
	}
}

// NewP256MultikeyVM builds a Multikey verification method from a P-256 public
// key. This is the representation the W3C ecdsa-rdfc-2019 and ecdsa-sd-2023
// suites specify; NewP256VM publishes the same key as a JWK instead.
func NewP256MultikeyVM(did, fragment string, pub *ecdsa.PublicKey) (VerificationMethodEntry, error) {
	if pub == nil {
		return VerificationMethodEntry{}, fmt.Errorf("NewP256MultikeyVM requires a non-nil public key")
	}
	if !eckey.IsPoint(pub) {
		return VerificationMethodEntry{}, fmt.Errorf("NewP256MultikeyVM: %w", ErrKeyNotPoint)
	}
	if pub.Curve != elliptic.P256() {
		return VerificationMethodEntry{}, fmt.Errorf("NewP256MultikeyVM requires a P-256 key")
	}
	mb, err := EncodePubMultibase(pub)
	if err != nil {
		return VerificationMethodEntry{}, err
	}
	return VerificationMethodEntry{
		ID:                 did + "#" + fragment,
		Type:               "Multikey",
		Controller:         did,
		PublicKeyMultibase: mb,
	}, nil
}

// NewP256VM builds a JsonWebKey2020 verification method from a P-256 public key.
// Used by ecdsa-rdfc-2019 and ecdsa-sd-2023. A key that ResolveJOSESigningVM needs as
// a JsonWebKey has to have its Type set to "JsonWebKey".
func NewP256VM(did, fragment string, pub *ecdsa.PublicKey) (VerificationMethodEntry, error) {
	if pub == nil {
		return VerificationMethodEntry{}, fmt.Errorf("NewP256VM requires a non-nil public key")
	}
	if !eckey.IsPoint(pub) {
		return VerificationMethodEntry{}, fmt.Errorf("NewP256VM: %w", ErrKeyNotPoint)
	}
	if pub.Curve != elliptic.P256() {
		return VerificationMethodEntry{}, fmt.Errorf("NewP256VM requires a P-256 key")
	}
	point, err := eckey.UncompressedBytes(pub)
	if err != nil {
		return VerificationMethodEntry{}, fmt.Errorf("NewP256VM: %w", err)
	}
	xb, yb := point[1:33], point[33:65]
	return VerificationMethodEntry{
		ID:         did + "#" + fragment,
		Type:       "JsonWebKey2020",
		Controller: did,
		PublicKeyJwk: &JWK{
			Kty: "EC",
			Crv: "P-256",
			X:   base64.RawURLEncoding.EncodeToString(xb),
			Y:   base64.RawURLEncoding.EncodeToString(yb),
		},
	}, nil
}
