// Package ctxhint holds the one rule for whether a refused @context is worth
// a hint to approve it: the callers that append such a hint all ask it.
package ctxhint

import (
	"errors"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

// Approvable reports whether err refuses a @context that approving its value
// would let through: an ErrUnknownContext that is neither ErrEmptyContext (no
// context to approve) nor ErrInvalidContextEntry (an entry that is never a
// context at a node). Inside a @json value approving such an entry does help,
// and no hint is given there: a rare case, accepted. A context the loader did
// not answer (ErrContextLoad, ErrContextOverflow) gets none either: its own
// text says what to do.
func Approvable(err error) bool {
	return errors.Is(err, processor.ErrUnknownContext) &&
		!errors.Is(err, processor.ErrEmptyContext) &&
		!errors.Is(err, processor.ErrInvalidContextEntry) &&
		!errors.Is(err, processor.ErrContextLoad) &&
		!errors.Is(err, processor.ErrContextOverflow)
}
