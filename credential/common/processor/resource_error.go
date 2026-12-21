package processor

import (
	"errors"

	"github.com/pilacorp/json-gold/ld"
)

// notWellFormedError is this package's own finding that a document is not
// well-formed JSON-LD: what json-gold's safe mode does not name.
type notWellFormedError struct{ msg string }

func (e *notWellFormedError) Error() string { return e.msg }

// NotWellFormed reports whether err, returned by ExpandJSONLD, says the
// document is not well-formed JSON-LD: a term or a type no context defines, a
// protected term redefined, a relative identifier, a context JSON-LD refuses.
//
// It is false for an error that does not blame the document: a context that
// could not be loaded, an answer from a context's URL that holds no @context
// (a gateway's error page with status 200), a limit reached (JSONLDLimits, the
// context limits), a wrong call. A caller that owes the document a verdict
// gives it only when this is true.
//
// The JSON-LD error codes decide, and the whole chain is read: json-gold wraps
// what goes wrong in a type-scoped or property-scoped context as "invalid
// scoped context", with the loading error or the overflow inside. The limits
// this package checks itself are plain errors, which carry no code.
func NotWellFormed(err error) bool {
	if err == nil || anyInChain(err, notJudged) {
		return false
	}
	var own *notWellFormedError
	var ldErr *ld.JsonLdError
	return errors.As(err, &own) || errors.As(err, &ldErr)
}

// notJudged reports whether err itself is a JSON-LD error about the context
// resources a document names and not about the document.
// LoadingDocumentFailed and RecursiveContextInclusion do not reach it today:
// the loader's failure arrives wrapped as a remote-context failure, and the
// recursion code is JSON-LD 1.0's name for the overflow. They stay in the list
// so the class is whole.
func notJudged(err error) bool {
	ldErr, ok := err.(*ld.JsonLdError)
	if !ok {
		return false
	}
	switch ldErr.Code {
	case ld.LoadingDocumentFailed, ld.LoadingRemoteContextFailed, ld.InvalidRemoteContext,
		ld.ContextOverflow, ld.RecursiveContextInclusion, ld.ScopedContextOverflow:
		return true
	}
	return false
}

// anyInChain reports whether match holds for err or for any error it wraps.
// errors.As stops at the first error of the type, which here is the outer one.
func anyInChain(err error, match func(error) bool) bool {
	if err == nil {
		return false
	}
	if match(err) {
		return true
	}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		return anyInChain(e.Unwrap(), match)
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			if anyInChain(inner, match) {
				return true
			}
		}
	}
	return false
}
