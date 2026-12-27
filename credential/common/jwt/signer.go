package jwt

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
)

// JWTSigner handles JWT signing operations.
//
// Deprecated: the SDK signs JWTs through module jose with SigningKey.Sign,
// which also checks the signature against the verification method. Nothing in
// the SDK calls this; it will be removed in a future release.
type JWTSigner struct {
	signer signer.SignerProvider
}

// NewJWTSigner creates a new JWT signer instance.
//
// Deprecated: the SDK signs JWTs through module jose with SigningKey.Sign,
// which also checks the signature against the verification method. Nothing in
// the SDK calls this; it will be removed in a future release.
func NewJWTSigner(signer signer.SignerProvider) *JWTSigner {
	return &JWTSigner{
		signer: signer,
	}
}

// SignString signs a string and returns the signature. It does not fold s to
// low-S as SigningKey.Accept does: it does not know the key's curve.
func (s *JWTSigner) SignString(signingString string) (string, error) {
	if s == nil || s.signer == nil {
		return "", fmt.Errorf("jwt signer: signer cannot be nil")
	}

	hash := sha256.Sum256([]byte(signingString))
	signature, err := s.signer.Sign(hash[:])
	if err != nil {
		return "", fmt.Errorf("jwt signer: failed to sign digest: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(jwtutil.TrimRecoveryByte(signature)), nil
}
