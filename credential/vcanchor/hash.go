package vcanchor

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

func normalizeHash32(value string) (string, []byte, error) {
	rawHex := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "0x")
	raw, err := hex.DecodeString(rawHex)
	if err != nil {
		return "", nil, fmt.Errorf("invalid 32-byte hash %q: %w", errtext.Clip(value), err)
	}
	if len(raw) != 32 {
		return "", nil, fmt.Errorf("invalid 32-byte hash %q: got %d bytes", errtext.Clip(value), len(raw))
	}

	return "0x" + hex.EncodeToString(raw), raw, nil
}

// normalizeTxHash returns a transaction hash as 0x and 64 lower-case hex digits.
// The zero hash is refused: it is what an unset value looks like, and it names no
// transaction.
func normalizeTxHash(value string) (string, error) {
	normalized, raw, err := normalizeHash32(value)
	if err != nil {
		return "", fmt.Errorf("invalid tx hash: %w", err)
	}
	if [32]byte(raw) == ([32]byte{}) {
		return "", errors.New("invalid tx hash: the zero hash names no transaction")
	}

	return normalized, nil
}

func hexHash(raw []byte) string {
	return "0x" + hex.EncodeToString(raw)
}
