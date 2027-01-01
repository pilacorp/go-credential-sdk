package ldproc

import (
	"errors"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/json-gold/ld"
	legacyld "github.com/piprate/json-gold/ld"
)

// releasedError is a JSON-LD error that errors.As also finds in the type v1.15.1
// returned, piprate's. The error of the library that did the work, the fork or,
// for an old canonical form, piprate, stays on the chain.
type releasedError struct {
	error
	released *legacyld.JsonLdError
}

func (e *releasedError) Unwrap() error { return e.error }

// As answers for piprate's type. errors.As asks it before it reads the chain,
// where ErrContextLoad and ErrContextOverflow have that type and a code of
// their own.
func (e *releasedError) As(target any) bool {
	t, ok := target.(**legacyld.JsonLdError)
	if ok {
		*t = e.released
	}
	return ok
}

// Is reports the error As hands out as part of the chain.
func (e *releasedError) Is(target error) bool { return target == error(e.released) }

// asReleased returns err with its text held to one line, as a releasedError when
// it is a JSON-LD error of the fork or of piprate. An answer from a context's URL
// that holds no @context has the code InvalidRemoteContext (JSON-LD 1.1 API
// §4.1.2); a context that could not be loaded for any other reason has the code
// LoadingRemoteContextFailed. Both have the whole error as Details. Any other
// error keeps its library's code and, as releasedDetails says, its details.
func asReleased(err error) error {
	line := errtext.OneLine(err)
	var ctxErr *contextError
	var inner *releasedError
	var ldErr *ld.JsonLdError
	var released *legacyld.JsonLdError
	switch {
	case errors.Is(err, errNoContext):
		released = legacyld.NewJsonLdError(legacyld.InvalidRemoteContext, line)
	case errors.As(err, &ctxErr), errors.Is(err, ErrContextOverflow):
		released = legacyld.NewJsonLdError(legacyld.LoadingRemoteContextFailed, line)
	case errors.As(err, &inner): // one entry point called another
		released = inner.released
	case errors.As(err, &ldErr):
		released = legacyld.NewJsonLdError(legacyld.ErrorCode(ldErr.Code), releasedDetails(ldErr.Details, err, line))
	case errors.As(err, &released): // piprate's own, from an old canonical form
		released = legacyld.NewJsonLdError(released.Code, releasedDetails(released.Details, err, line))
	default:
		return line
	}
	return &releasedError{line, released}
}

// releasedDetails returns details, those of a JSON-LD error on the chain of err,
// with a text held to one line: they can repeat the sender's document. line is
// what errtext.OneLine made of err. A string stays a string, since released code
// may assert it. Any other value is replaced by line when the text of err, which
// holds its text, was too long or did not print. Formatting the value again to
// see that would double the work a sender can cause.
func releasedDetails(details any, err, line error) any {
	if s, ok := details.(string); ok {
		return errtext.OneLine(errors.New(s)).Error()
	}
	if line != err {
		return line
	}
	return details
}
