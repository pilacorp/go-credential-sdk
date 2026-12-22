package didcomm

import (
	"fmt"

	"github.com/pilacorp/go-credential-sdk/didcomm/crypto"
	"github.com/pilacorp/go-credential-sdk/didcomm/jwe"
)

// Encrypt encrypts plaintext for the other holder of key and returns a
// flattened JWE JSON serialization (RFC 7516 §7.2.2) with the protected
// header {"alg":"dir","enc":"A256GCM"}. key is the content encryption key
// (RFC 7518 §4.5) and must be the 32 bytes SenderKey returns for the
// recipient. The encoded protected header is authenticated as AAD (RFC 7516
// §5.1 step 14). plaintext is at most MaxPlaintextBytes, so every message
// Encrypt writes is one DecryptJWE reads. It is never compressed: RFC 8725 §3.6
// says that data SHOULD NOT be compressed before encryption.
//
// Any library that supports this serialization with "dir" and "A256GCM" reads
// the message, given the key. The message names neither its sender nor its
// key. RFC 7516 §6, through RFC 7515 §6, says a producer SHOULD identify the
// key unless the application has another way to determine it, so a recipient
// with several senders has to learn from elsewhere whose key to use.
//
// Each call draws a random 96-bit IV. RFC 7518 §8.4 allows at most 2^32
// messages under one key, and the key SenderKey returns is the same for every
// message from one sender to one recipient. The SDK does not count them: a
// caller that may reach that number must change a key pair first.
func Encrypt(key []byte, plaintext string) (string, error) {
	if len(plaintext) > MaxPlaintextBytes {
		return "", fmt.Errorf("plaintext is %d bytes; at most %d are encrypted", len(plaintext), MaxPlaintextBytes)
	}

	if len(key) != keySize {
		return "", fmt.Errorf("invalid key size: got %d bytes, want %d for %s", len(key), keySize, jwe.Encryption)
	}

	nonce, ciphertext, tag, err := crypto.EncryptAESGCM(key, []byte(plaintext), []byte(jwe.ProtectedHeader))
	if err != nil {
		return "", fmt.Errorf("encrypt: %w", err)
	}

	return jwe.BuildJWE(jwe.ProtectedHeader, nonce, ciphertext, tag)
}
