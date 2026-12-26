package didcontract

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rpc"

	"github.com/pilacorp/go-credential-sdk/didv2/internal/rpccall"
)

// TestReadsReportWhyRPCIsUnavailable checks that a contract built without a
// working RPC still constructs, and that read operations then return the reason
// instead of a generic message.
func TestReadsReportWhyRPCIsUnavailable(t *testing.T) {
	for _, tt := range []struct {
		name, rpcURL, wantInErr string
	}{
		{"no RPC URL", "", "no RPC URL is configured"},
		{"unsupported scheme", "foo://rpc.example", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := NewContract(&Config{
				RPCURL:          tt.rpcURL,
				ContractAddress: "0x75e7b09a24bce5a921babe27b62ec7bfe2230d6a",
				ChainID:         1,
			})
			if err != nil {
				t.Fatalf("NewContract: %v", err)
			}
			defer c.Close()
			// The dial error is wrapped, so its cause stays reachable.
			_, nonceErr := c.GetNonce(context.Background(), common.Address{})
			_, epochErr := c.GetCapabilityEpoch(context.Background(), "0x5b6a5525e2c2d2428554b04d24b3bb5c1f3f5ae3")
			for name, err := range map[string]error{"GetNonce": nonceErr, "GetCapabilityEpoch": epochErr} {
				if err == nil || errors.Unwrap(err) == nil || !strings.Contains(err.Error(), tt.wantInErr) {
					t.Errorf("%s error = %v, want a wrapped cause containing %q", name, err, tt.wantInErr)
				}
			}
		})
	}
}

// common.HexToAddress makes another account of these, and its epoch is not the
// signer's. The address is refused before the contract asks for an RPC.
func TestTheEpochNeedsAnAddress(t *testing.T) {
	c, _ := newContract(t, &Config{ContractAddress: "0x75e7b09a24bce5a921babe27b62ec7bfe2230d6a", ChainID: 1})

	const addr = "0x5b6a5525e2c2d2428554b04d24b3bb5c1f3f5ae3"
	for _, bad := range []string{"", "did:nda:" + addr, addr[:41]} {
		if _, err := c.GetCapabilityEpoch(t.Context(), bad); err == nil || !strings.Contains(err.Error(), "invalid signer address") {
			t.Errorf("GetCapabilityEpoch(%q): %v", bad, err)
		}
	}
}

const testAccount = "0x5b6a5525e2c2d2428554b04d24b3bb5c1f3f5ae3"

// reads runs the three reads of the package against the node at rpcURL.
func reads(ctx context.Context, t *testing.T, rpcURL string) map[string]error {
	t.Helper()

	c, err := NewContract(&Config{RPCURL: rpcURL, ContractAddress: "0x75e7b09a24bce5a921babe27b62ec7bfe2230d6a", ChainID: 1})
	if err != nil {
		t.Fatalf("NewContract: %v", err)
	}
	defer c.Close()

	out := map[string]error{}
	_, out["GetNonce"] = c.GetNonce(ctx, common.HexToAddress(testAccount))
	_, out["GetCapabilityEpoch"] = c.GetCapabilityEpoch(ctx, testAccount)
	if c.rpcClient != nil {
		_, out["HasRole"] = HasRole(ctx, c.rpcClient, common.Address{1}, SubtreeWriterRole, common.HexToAddress(testAccount))
	}
	return out
}

// silentNode accepts connections, reads, and never answers.
func silentNode(t *testing.T) string {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	return l.Addr().String()
}

func shortTimeout(t *testing.T) {
	t.Helper()

	old := rpccall.Timeout
	rpccall.Timeout = 100 * time.Millisecond
	t.Cleanup(func() { rpccall.Timeout = old })
}

// The RPC client has no timeout of its own: a node that accepts and stays
// silent held a caller without a deadline for good.
func TestASilentNodeDoesNotHoldTheCaller(t *testing.T) {
	shortTimeout(t)
	addr := silentNode(t)
	var none context.Context

	for _, tc := range []struct {
		scheme string
		ctx    context.Context
		reads  int
	}{{"http", t.Context(), 3}, {"http", none, 3}, {"ws", t.Context(), 2}} {
		start := time.Now()
		got := reads(tc.ctx, t, tc.scheme+"://"+addr)
		if len(got) != tc.reads {
			t.Errorf("%s: %d reads, want %d", tc.scheme, len(got), tc.reads)
		}
		for name, err := range got {
			var timeout net.Error
			if !errors.As(err, &timeout) || !timeout.Timeout() {
				t.Errorf("%s %s: %v, want a timeout", tc.scheme, name, err)
			}
			if tc.scheme == "http" && !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("%s %s: %v, want context.DeadlineExceeded", tc.scheme, name, err)
			}
		}
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("%s: took %v", tc.scheme, took)
		}
	}
}

func TestTheDeadlineOfTheCallerBoundsTheDial(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	c, err := NewContractContext(ctx, &Config{RPCURL: "ws://" + silentNode(t), ContractAddress: "0x75e7b09a24bce5a921babe27b62ec7bfe2230d6a", ChainID: 1})
	if err != nil {
		t.Fatalf("NewContractContext: %v", err)
	}
	defer c.Close()
	if c.dialErr == nil || time.Since(must(ctx.Deadline())) > 10*time.Second {
		t.Errorf("dialErr = %v, want the dial ended by the caller's deadline", c.dialErr)
	}
}

func must(at time.Time, _ bool) time.Time { return at }

// go-ethereum uses the dial context for the connect only, so ending it after
// the dial leaves the client working.
func TestAClientAnswersAfterItsDialContextEnded(t *testing.T) {
	server := rpc.NewServer()
	defer server.Stop()
	if err := server.RegisterName("eth", ethAPI{}); err != nil {
		t.Fatal(err)
	}
	node := httptest.NewServer(server.WebsocketHandler([]string{"*"}))
	defer node.Close()

	c, err := NewContract(&Config{RPCURL: "ws" + strings.TrimPrefix(node.URL, "http"), ContractAddress: "0x75e7b09a24bce5a921babe27b62ec7bfe2230d6a", ChainID: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if nonce, err := c.GetNonce(t.Context(), common.Address{}); err != nil || nonce != 7 {
		t.Errorf("GetNonce = %d, %v, want 7", nonce, err)
	}
}

type ethAPI struct{}

func (ethAPI) GetTransactionCount(common.Address, string) string { return "0x7" }

// Providers put the API key in the path of the RPC URL, and callers log errors.
func TestErrorsLeaveTheRPCURLOut(t *testing.T) {
	const secret = "SECRETKEY"
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no project "+r.URL.Path, http.StatusUnauthorized)
	}))
	defer node.Close()
	closed := httptest.NewServer(nil)
	closed.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://node.example:bad"+r.URL.Path)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()

	for _, tc := range []struct {
		name, rpcURL, want string
		is                 func(error) bool
	}{
		{"status", node.URL + "/v3/" + secret, `the node answered "401 Unauthorized"`, func(err error) bool {
			var e rpc.HTTPError
			return errors.As(err, &e) && e.StatusCode == http.StatusUnauthorized
		}},
		{"refused", closed.URL + "/v3/" + secret, "connection refused", func(err error) bool {
			var e *url.Error
			return errors.As(err, &e)
		}},
		{"key as the scheme", secret + ":@node.example/v3", "the RPC URL does not start with http://", nil},
		{"key before a path", secret + ":/v3", "the RPC URL does not start with http://", nil},
		{"bad redirect", redirect.URL + "/v3/" + secret, "the node redirects to a URL that is not valid", nil},
		{"no scheme", "node.example/" + secret, "IPC socket: ", nil},
		{"no URL", "https://node.example:" + secret, "the URL is not valid", nil},
	} {
		for name, err := range reads(t.Context(), t, tc.rpcURL) {
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s, %s: %v, want %q", tc.name, name, err, tc.want)
				continue
			}
			if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(secret)) || strings.Contains(err.Error(), "\n") || len(err.Error()) > 2<<10 {
				t.Errorf("%s, %s: the text holds the key or is not one short line: %v", tc.name, name, err)
			}
			if tc.is != nil && !tc.is(err) {
				t.Errorf("%s, %s: the cause is not in the chain of %v", tc.name, name, err)
			}
		}
	}

}
