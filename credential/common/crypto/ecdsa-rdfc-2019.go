package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/hex"
	"fmt"
	"math/big"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
)

func ECDSAVerifySignature(pubKey *ecdsa.PublicKey, signature string, msg []byte) (bool, error) {
	if pubKey == nil {
		return false, fmt.Errorf("public key is nil")
	}
	if !eckey.IsPoint(pubKey) {
		return false, eckey.ErrNotPoint
	}

	// Decode hex-encoded signature
	sigBytes, err := hex.DecodeString(signature)
	if err != nil {
		return false, fmt.Errorf("failed to decode signature: %v", err)
	}

	// 64 bytes r||s, or 65 with v; v must be a real recovery id.
	var rsBytes []byte
	if len(sigBytes) == 65 {
		switch sigBytes[64] {
		case 0, 1, 27, 28:
		default:
			return false, fmt.Errorf("invalid signature recovery byte: got %d, want 0, 1, 27 or 28", sigBytes[64])
		}
		rsBytes = sigBytes[:64]
	} else if len(sigBytes) == 64 {
		rsBytes = sigBytes
	} else {
		return false, fmt.Errorf("invalid signature length: got %d, want 64 or 65 bytes", len(sigBytes))
	}

	// Use messageBytes directly (no hashing, assuming signRaw signs raw bytes)
	r := new(big.Int).SetBytes(rsBytes[:32])
	s := new(big.Int).SetBytes(rsBytes[32:])

	// Verify the signature
	verified := ecdsa.Verify(pubKey, msg, r, s)
	if !verified {
		return false, nil
	}

	return true, nil
}

// VerifyKeyPair verifies if a private key and public key match. It compares
// points, not Curve values, so a secp256k1 key from btcec matches the same key
// from go-ethereum.
func VerifyKeyPair(privateKey *ecdsa.PrivateKey, publicKey *ecdsa.PublicKey) bool {
	if privateKey == nil {
		return false
	}
	derived, err := eckey.UncompressedBytes(&privateKey.PublicKey)
	if err != nil {
		return false
	}
	given, err := eckey.UncompressedBytes(publicKey)
	if err != nil {
		return false
	}
	return bytes.Equal(derived, given)
}

// VerifyKeyPairFromHex verifies if a private key (hex) and public key (hex) match.
func VerifyKeyPairFromHex(privateKeyHex, publicKeyHex string) (bool, error) {
	// Convert hex-encoded private key to ECDSA private key
	privateKey, err := crypto.HexToECDSA(privateKeyHex)
	if err != nil {
		return false, fmt.Errorf("failed to convert private key hex: %w", err)
	}

	// Decode hex-encoded public key
	publicKeyBytes, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		return false, fmt.Errorf("failed to decode public key hex: %w", err)
	}

	// Handle compressed public key (33 bytes) by converting to uncompressed (65 bytes)
	if len(publicKeyBytes) == 33 && (publicKeyBytes[0] == 0x02 || publicKeyBytes[0] == 0x03) {
		pubKeyParsed, err := btcec.ParsePubKey(publicKeyBytes)
		if err != nil {
			return false, fmt.Errorf("failed to parse compressed public key: %w", err)
		}
		publicKeyBytes = pubKeyParsed.SerializeUncompressed()
	}

	// Unmarshal public key bytes to ECDSA public key
	publicKey, err := crypto.UnmarshalPubkey(publicKeyBytes)
	if err != nil {
		return false, fmt.Errorf("failed to unmarshal public key: %w", err)
	}

	// Verify if the private key's derived public key matches the provided public key
	return VerifyKeyPair(privateKey, publicKey), nil
}
