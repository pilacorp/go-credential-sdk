package didcomm

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/pilacorp/go-credential-sdk/didcomm/jwe"
)

// SenderKey returns the 32-byte key the sender passes to Encrypt for one
// recipient: recipientPubHex is the recipient's secp256k1 public key (hex
// without 0x; compressed, uncompressed or hybrid) and senderPrivHex the
// sender's own 32-byte private key (hex). The recipient derives the same key
// with RecipientKey. The sender's own public key is refused as the
// recipient's.
//
// The derivation is this SDK's own: RFC 7518 §4.5 leaves the origin of a "dir"
// key to the application, and another library must be given the key. It is the
// Concat KDF laid out as in RFC 7518 §4.6.2 over the ECDH X coordinate, with
// AlgorithmID "A256GCM", PartyUInfo the sender's compressed public key,
// PartyVInfo the recipient's, and keydatalen 256; it is not ECDH-ES. Naming
// both parties in their roles gives each direction its own key, so a message
// sent back to its author does not decrypt.
//
// Both key pairs are static, so the key is the same for every message from one
// sender to one recipient. Whoever gets either private key reads every message
// between the two, past ones included, and can write messages in either
// direction. Use a key pair made for this and not one that signs: SP 800-56A
// Rev. 3 §5.6.3.2 forbids sharing a static key pair between the two uses.
//
// This is not an SP 800-56A scheme, which requires a nonce in every agreement
// that uses only static keys (Rev. 3 §6.3). The key proves who the other party
// is only if the caller knows that the public key is theirs.
func SenderKey(recipientPubHex, senderPrivHex string) ([]byte, error) {
	recipient, err := parsePublicKey(recipientPubHex)
	if err != nil {
		return nil, err
	}
	sender, err := parsePrivateKey(senderPrivHex)
	if err != nil {
		return nil, err
	}

	return directionKey(sender, recipient, sender.PubKey(), recipient)
}

// RecipientKey returns the 32-byte key the recipient passes to DecryptJWE
// for messages from one sender: senderPubHex is the sender's secp256k1
// public key and recipientPrivHex the recipient's own 32-byte private key, both
// written as for SenderKey. It is the key SenderKey gives that sender for this
// recipient, and not the key for the other direction. The recipient's own
// public key is refused as the sender's.
func RecipientKey(senderPubHex, recipientPrivHex string) ([]byte, error) {
	sender, err := parsePublicKey(senderPubHex)
	if err != nil {
		return nil, err
	}
	recipient, err := parsePrivateKey(recipientPrivHex)
	if err != nil {
		return nil, err
	}

	return directionKey(recipient, sender, sender, recipient.PubKey())
}

// directionKey derives the key for messages from sender to recipient, own
// being the private key of whichever of the two is deriving it and peer the
// other's public key. The two must differ: with one key pair on both sides
// both directions share one key, and a message sent back to its author
// decrypts. RFC 7518 §4.6.2 asks the same of apu and apv.
func directionKey(own *secp256k1.PrivateKey, peer, sender, recipient *secp256k1.PublicKey) ([]byte, error) {
	if sender.IsEqual(recipient) {
		return nil, errors.New("the public key is the caller's own; it must be the other party's")
	}
	z := secp256k1.GenerateSharedSecret(own, peer)

	return concatKDF(z, jwe.Encryption, sender.SerializeCompressed(), recipient.SerializeCompressed(), 8*keySize), nil
}

// parsePublicKey reads a public key written as plain hex, without a 0x
// prefix: the form the README and the secp256k1 serializers produce. Unlike a
// DID document's key, which digitalcredential/didresolver reads with its 0x,
// nothing here is a document field. The key may be compressed or uncompressed
// (SEC 1 §2.3.3), or hybrid, a form of X9.62 that RFC 5480 §2.2 forbids in a
// certificate but secp256k1.ParsePubKey reads: each names one point and so one
// party.
func parsePublicKey(pubHex string) (*secp256k1.PublicKey, error) {
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key: %w", err)
	}
	pub, err := secp256k1.ParsePubKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	return pub, nil
}

func parsePrivateKey(privHex string) (*secp256k1.PrivateKey, error) {
	privBytes, err := hex.DecodeString(privHex)
	if err != nil {
		return nil, fmt.Errorf("failed to decode private key: %w", err)
	}
	if len(privBytes) != 32 {
		return nil, fmt.Errorf("invalid private key: got %d bytes, want 32", len(privBytes))
	}
	// A value of n or more would be reduced mod n into another key.
	var scalar secp256k1.ModNScalar
	if overflow := scalar.SetByteSlice(privBytes); overflow || scalar.IsZero() {
		return nil, errors.New("invalid private key: not in [1, n-1]")
	}

	return secp256k1.NewPrivateKey(&scalar), nil
}

// concatKDF is the single-step KDF of NIST SP 800-56A Rev. 2 §5.8.1 with SHA-256,
// with OtherInfo laid out as RFC 7518 §4.6.2 specifies. keyBits must be a
// multiple of 8.
func concatKDF(z []byte, algorithmID string, apu, apv []byte, keyBits int) []byte {
	otherInfo := lengthPrefixed(nil, []byte(algorithmID))
	otherInfo = lengthPrefixed(otherInfo, apu)
	otherInfo = lengthPrefixed(otherInfo, apv)
	otherInfo = binary.BigEndian.AppendUint32(otherInfo, uint32(keyBits))

	var out []byte
	for counter := uint32(1); len(out)*8 < keyBits; counter++ {
		h := sha256.New()
		h.Write(binary.BigEndian.AppendUint32(nil, counter))
		h.Write(z)
		h.Write(otherInfo)
		out = h.Sum(out)
	}

	return out[:keyBits/8]
}

func lengthPrefixed(dst, data []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(data)))
	return append(dst, data...)
}
