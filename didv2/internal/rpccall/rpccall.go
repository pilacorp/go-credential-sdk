// Package rpccall says how long module didv2 waits for a blockchain node and
// how it words the node's failure, for didcontract and subdid.
package rpccall

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/rpc"

	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
)

// Timeout bounds one connect or one read when the caller set no deadline: the
// RPC client has none for a first connect or for an answer. A var so that a
// test can shorten it.
var Timeout = 30 * time.Second

// Context returns ctx as it is when it has a deadline, else with one Timeout
// away. A nil ctx is context.Background().
func Context(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}

	return context.WithTimeout(ctx, Timeout)
}

// CheckURL refuses a URL whose scheme the RPC client does not know, which it
// would print: in "key:@host/v3" and "key:/v3" the parser takes the key for the
// scheme. A URL that does not parse is left to the client.
func CheckURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil //nolint:nilerr // Error words the client's refusal
	}
	switch u.Scheme {
	case "http", "https", "ws", "wss", "stdio", "":
		return nil
	}

	return errors.New("the RPC URL does not start with http://, https://, ws:// or wss://")
}

// Error words err, an error of an RPC client, on one bounded line without the
// path, the query and the credentials of the configured URL, which can hold an
// API key, and without the body of an HTTP error response. The cause stays in
// the chain; printing the *url.Error found that way prints the URL. Error(nil)
// is nil.
func Error(err error) error {
	if err == nil {
		return nil
	}

	return &reworded{text: text(err), cause: err}
}

type reworded struct {
	text  string
	cause error
}

func (e *reworded) Error() string { return e.text }

func (e *reworded) Unwrap() error { return e.cause }

func text(err error) string {
	var httpErr rpc.HTTPError
	if errors.As(err, &httpErr) {
		return "the node answered " + errtext.Quote(httpErr.Status)
	}
	var rpcErr rpc.Error
	if errors.As(err, &rpcErr) {
		return fmt.Sprintf("JSON-RPC error %d: %s", rpcErr.ErrorCode(), errtext.Quote(rpcErr.Error()))
	}

	// The client takes a URL without a scheme for the path of an IPC socket.
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Net == "unix" {
		return "IPC socket: " + errtext.Quote(opErr.Err.Error())
	}
	if pathErr, ok := err.(*fs.PathError); ok { // a named pipe on Windows
		return "IPC socket: " + errtext.Quote(pathErr.Err.Error())
	}

	for {
		// A transport that fetches a token puts one *url.Error inside another.
		var urlErr *url.Error
		if !errors.As(err, &urlErr) {
			// net/http writes this URL into the text itself, and a redirect
			// usually repeats the path it was asked for.
			if strings.HasPrefix(err.Error(), "failed to parse Location header ") {
				return "the node redirects to a URL that is not valid"
			}

			return errtext.Quote(err.Error())
		}
		if urlErr.Op == "parse" {
			// The reason quotes part of the URL: `invalid port ":secret"`.
			return "the URL is not valid"
		}
		err = urlErr.Err
	}
}
