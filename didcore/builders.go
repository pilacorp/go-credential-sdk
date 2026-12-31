package didcore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"

	"github.com/pilacorp/go-credential-sdk/didcore/internal/eckey"
)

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
// Used by ecdsa-rdfc-2019 and ecdsa-sd-2023.

// NewP256VM builds a JsonWebKey2020 verification method from a P-256 public key.
// Used by ecdsa-rdfc-2019 and ecdsa-sd-2023.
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
