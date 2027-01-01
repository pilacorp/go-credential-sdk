package errtext

// Reworded returns an error whose text is text and which unwraps to cause.
// Copied from credential/internal/errtext, which another module cannot import.
func Reworded(text string, cause error) error {
	return &reworded{text: text, cause: cause}
}

type reworded struct {
	text  string
	cause error
}

func (e *reworded) Error() string { return e.text }

func (e *reworded) Unwrap() error { return e.cause }
