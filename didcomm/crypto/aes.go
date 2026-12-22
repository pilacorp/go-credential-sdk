package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
)

// EncryptAESGCM seals plaintext with AES-GCM under key, authenticating aad
// too, and returns the random 96-bit nonce, the ciphertext and the 128-bit
// tag (RFC 7518 §5.3) separately, as a JWE carries them (RFC 7516 §7.2.1).
// The ciphertext's capacity ends where the tag begins, so appending to it
// reallocates and cannot overwrite the tag.
func EncryptAESGCM(key, plaintext, aad []byte) (nonce, ciphertext, tag []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("aes new cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("aes new gcm: %w", err)
	}

	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, nil, fmt.Errorf("generate nonce: %w", err)
	}

	// Seal appends the tag to the ciphertext.
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	split := len(sealed) - gcm.Overhead()

	// The ciphertext's capacity ends at the tag, so a caller appending to it
	// reallocates rather than writing over the tag.
	return nonce, sealed[:split:split], sealed[split:], nil
}
