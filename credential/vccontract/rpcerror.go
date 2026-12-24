package vccontract

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"

	"github.com/ethereum/go-ethereum/rpc"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// checkScheme refuses a URL whose scheme the RPC client does not know, which it
// would print: in "key:@host/v3" and "key:/v3" the parser takes the key for the
// scheme. A URL that does not parse is left to the client.
func checkScheme(rpcURL string) error {
	u, err := url.Parse(rpcURL)
	if err != nil {
		return nil //nolint:nilerr // rpcError words the client's refusal
	}
	switch u.Scheme {
	case "http", "https", "ws", "wss", "stdio", "":
		return nil
	}

	return errors.New("the RPC URL does not start with http://, https://, ws:// or wss://")
}

// rpcError rewords an error of the RPC client so that its text leaves out the
// path, the query and the credentials of the RPC URL and the body of an HTTP
// error response, and is bounded. What the node says in a JSON-RPC error is
// shown, quoted: an operator needs "execution reverted". The error stays in the
// chain.
func rpcError(err error) error {
	var httpErr rpc.HTTPError
	if errors.As(err, &httpErr) {
		return errtext.Reworded("the node answered "+errtext.Line(httpErr.Status), err)
	}

	var rpcErr rpc.Error
	if errors.As(err, &rpcErr) {
		return errtext.Reworded(fmt.Sprintf("JSON-RPC error %d: %q", rpcErr.ErrorCode(), errtext.Clip(rpcErr.Error())), err)
	}

	// A URL without a scheme is taken as the path of an IPC socket, and the
	// error of opening one prints that path.
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Net == "unix" {
		return errtext.Reworded("IPC socket: "+errtext.Clip(opErr.Err.Error()), err)
	}

	// A Windows pipe gives the *fs.PathError itself. One deeper in the chain is
	// about another file, such as a CA certificate, and is left as it is.
	if pathErr, ok := err.(*fs.PathError); ok {
		return errtext.Reworded("IPC socket: "+errtext.Clip(pathErr.Err.Error()), err)
	}

	return errtext.WithoutURL(err)
}
