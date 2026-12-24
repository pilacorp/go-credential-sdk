package rpccall

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/rpc"
)

type nodeError string

func (e nodeError) Error() string  { return string(e) }
func (e nodeError) ErrorCode() int { return 3 }

func TestError(t *testing.T) {
	const secret = "SECRET"
	refused := errors.New("connect: connection refused")
	inURL := func(cause error) error {
		return &url.Error{Op: "Post", URL: "https://user:" + secret + "@node.example/v3/" + secret, Err: cause}
	}
	long := strings.Repeat("x", 1<<20)

	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"HTTP status, body left out": {
			rpc.HTTPError{StatusCode: 502, Status: "502 Bad\nGateway", Body: []byte(secret)}, `the node answered "502 Bad\nGateway"`,
		},
		"JSON-RPC error": {
			fmt.Errorf("call: %w", nodeError("execution\nreverted")), `JSON-RPC error 3: "execution\nreverted"`,
		},
		"IPC socket": {
			&net.OpError{Op: "dial", Net: "unix", Addr: &net.UnixAddr{Name: secret}, Err: refused}, `IPC socket: "connect: connection refused"`,
		},
		"named pipe on Windows": {
			&fs.PathError{Op: "open", Path: `\\.\pipe\` + secret, Err: fs.ErrNotExist}, `IPC socket: "file does not exist"`,
		},
		"a file inside a TCP failure is named": {
			inURL(&fs.PathError{Op: "open", Path: "/etc/ca.pem", Err: fs.ErrNotExist}), `"open /etc/ca.pem: file does not exist"`,
		},
		"TCP": {
			inURL(&net.OpError{Op: "dial", Net: "tcp", Err: refused}), `"dial tcp: connect: connection refused"`,
		},
		"a URL error inside another": {
			inURL(inURL(refused)), `"connect: connection refused"`,
		},
		"a URL that does not parse": {
			&url.Error{Op: "parse", URL: secret, Err: errors.New("invalid port :" + secret)}, "the URL is not valid",
		},
		"anything else": {errors.New("a\r\nb"), `"a\r\nb"`},
		"a long status": {
			rpc.HTTPError{Status: long}, `the node answered "` + long[:256] + `"...`,
		},
		"a long message": {nodeError(long), `JSON-RPC error 3: "` + long[:256] + `"...`},
	} {
		t.Run(name, func(t *testing.T) {
			got := Error(tc.err)
			if got.Error() != tc.want {
				t.Errorf("Error = %.600s, want %.600s", got, tc.want)
			}
			if errors.Unwrap(got) == nil || fmt.Sprintf("%#v", errors.Unwrap(got)) != fmt.Sprintf("%#v", tc.err) {
				t.Errorf("the cause is %T, want the error itself", errors.Unwrap(got))
			}
		})
	}
	if err := Error(nil); err != nil {
		t.Errorf("Error(nil) = %v, want nil", err)
	}
}

func TestCheckURL(t *testing.T) {
	for _, key := range []string{"SECRET:@node.example/v3", "SECRET:/v3", "SECRET://node.example", "SECRET:"} {
		err := CheckURL(key)
		if err == nil || strings.Contains(strings.ToUpper(err.Error()), "SECRET") {
			t.Errorf("%s: %v, want a refusal that does not name the scheme", key, err)
		}
	}
	for _, ok := range []string{"https://user:pw@node.example/v3", "HTTP://h", "ws://127.0.0.1:1", "wss://h", "stdio://", "/tmp/geth.ipc", ":not a URL"} {
		if err := CheckURL(ok); err != nil {
			t.Errorf("CheckURL(%q) = %v", ok, err)
		}
	}
}

func TestContext(t *testing.T) {
	var none context.Context
	for name, parent := range map[string]context.Context{"nil": none, "no deadline": t.Context()} {
		before := time.Now()
		ctx, cancel := Context(parent)
		if at, ok := ctx.Deadline(); !ok || at.Before(before.Add(Timeout)) || at.After(time.Now().Add(Timeout)) {
			t.Errorf("%s: deadline %v, %v, want one in %v", name, at, ok, Timeout)
		}
		cancel()
		if ctx.Err() == nil {
			t.Errorf("%s: cancel does not end the context", name)
		}
	}

	for _, d := range []time.Duration{time.Second, 2 * Timeout} {
		parent, stop := context.WithTimeout(t.Context(), d)
		ctx, cancel := Context(parent)
		cancel()
		want, _ := parent.Deadline()
		if at, _ := ctx.Deadline(); !at.Equal(want) || ctx.Err() != nil {
			t.Errorf("a deadline in %v: got %v (%v), want it used as it is", d, at, ctx.Err())
		}
		stop()
	}
}
