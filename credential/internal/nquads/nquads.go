// Package nquads holds the N-Quads a Data Integrity proof hashes: turning them
// into bytes, one copy for processor.Canonicalize and the jsonmap proof-set
// cache so that the two fail alike, and reading them back.
package nquads

import (
	"errors"
	"fmt"
	"strings"
)

// ErrEmpty is the error for a canonical form that holds no statement: nothing
// in the document expands under its @context, so a signature or a hash of it
// would commit to nothing, and be the same for every such document.
var ErrEmpty = errors.New("canonicalization produced no N-Quads; nothing in the document expands under its @context")

// Join turns the result of processor.CanonicalizeNQuads into the bytes
// processor.Canonicalize returns, errors included.
func Join(nquads []string, err error) ([]byte, error) {
	if err != nil {
		return nil, fmt.Errorf("failed to canonicalize document: %w", err)
	}

	// An empty dataset would make the signature commit to nothing.
	canonical := []byte(strings.Join(nquads, ""))
	if len(canonical) == 0 {
		return nil, ErrEmpty
	}

	return canonical, nil
}
