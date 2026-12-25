package errtext

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// Reworded returns an error whose text is text and which unwraps to cause.
func Reworded(text string, cause error) error {
	return &reworded{text: text, cause: cause}
}

type reworded struct {
	text  string
	cause error
}

func (e *reworded) Error() string { return e.text }

func (e *reworded) Unwrap() error { return e.cause }

// OneLine returns err, the error of a library that may repeat its input, as it
// is when its text is one printable line of at most maxText bytes, and worded as
// Line writes it otherwise. The cause stays in the chain.
func OneLine(err error) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	if len(text) <= maxText && !strings.ContainsFunc(text, func(r rune) bool { return !strconv.IsPrint(r) }) {
		return err
	}
	return Reworded(Line(text), err)
}

// WithoutURL returns err, an error of a client whose URL this process was
// configured with, worded without that URL, which can hold an API key or a
// password. The text is written as Line writes it. The cause stays in the chain, so
// errors.Is and errors.As work; printing the *url.Error found that way prints
// the URL.
//
// It is not for a URL that a credential or a document chose: the reader needs
// to see that one.
func WithoutURL(err error) error {
	cause := err
	for {
		// A transport that fetches a token puts one *url.Error inside another.
		var urlErr *url.Error
		if !errors.As(cause, &urlErr) {
			return Reworded(withoutQuotedURL(cause.Error()), err)
		}
		if urlErr.Op == "parse" {
			// The reason quotes part of the URL: `invalid port ":secret"`.
			return Reworded("the URL is not valid", err)
		}
		cause = urlErr.Err
	}
}

// withoutQuotedURL words the two errors in which net/http writes part of a URL
// into the text itself, and any other as Line does.
func withoutQuotedURL(text string) string {
	switch {
	case strings.HasPrefix(text, "failed to parse Location header "):
		// A redirect usually repeats the path it was asked for.
		return "the answer redirects to a URL that is not valid"
	case strings.HasPrefix(text, "unsupported protocol scheme "):
		// In "key:@host/v3" and "key:/v3" the parser takes the key for the scheme.
		return "the URL does not start with http:// or https://"
	}
	return Line(text)
}
