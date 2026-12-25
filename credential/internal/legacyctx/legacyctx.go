// Package legacyctx holds the token that turns on, in
// processor.JSONLDOptions, the @context spellings SDK v1.15.1 and earlier
// bundled. Code outside this module cannot name the token, and a zero one,
// which generic code can still make, turns nothing on: only New does, so only
// the module's legacy path (internal/legacydoc, under vc.WithLegacyDocuments
// and vp.WithLegacyDocuments) turns them on. It is removed with those options.
//
// It also holds ProofOption, the hook through which that path reaches the proof
// check of jsonmap.
package legacyctx

// Token is the argument of processor.JSONLDOptions.LegacyContextSpellings.
type Token struct{ p *byte }

var issued byte

// New returns a token that Valid accepts.
func New() Token { return Token{p: &issued} }

// Valid reports whether t came from New.
func (t Token) Valid() bool { return t.p == &issued }
