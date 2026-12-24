package vccontract

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/rpc"
)

// Callers log these errors, and an RPC URL usually holds the provider's API key.
// So every failure of an endpoint is checked through the public API for two
// things: the text says what went wrong, and it does not say where the client
// was configured to look.

const rpcKey = "s3cret-api-key"

// maxErrorText is well over what one cut value and the words around it take.
const maxErrorText = 2 << 10

// byTx asks the endpoint for a receipt.
func byTx(registry *CredentialRegistry) error {
	leaf, sibling, _ := twoLeafTree()
	_, err := registry.VerifyVCHashByTx(context.Background(), &VerifyByTxRequest{
		IssuerAddress: issuerAddress.Hex(),
		Leaf:          hexOf(leaf),
		Proof:         []string{hexOf(sibling)},
		TxHash:        hexOf(mkLeaf(0xcd)),
	})

	return err
}

// ethCall asks the endpoint for a view function.
func ethCall(registry *CredentialRegistry) error {
	_, err := registry.HasTree(context.Background(), issuerAddress.Hex(), 1)

	return err
}

// endpointFailure is the first error of connecting to rpcURL and calling it.
func endpointFailure(t *testing.T, rpcURL string, call func(*CredentialRegistry) error) error {
	t.Helper()

	registry, err := NewCredentialRegistry(rpcURL, registryAddress.Hex())
	if err != nil {
		return err
	}
	defer registry.Close()

	if err := call(registry); err != nil {
		return err
	}
	t.Fatal("a failing endpoint gave no error")

	return nil
}

// jsonRPCError answers every request with a JSON-RPC error carrying message.
func jsonRPCError(message string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&request)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      request.ID,
			"error":   map[string]any{"code": -32000, "message": message},
		})
	}
}

func serveRPC(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	return server.URL + "/v1/" + rpcKey
}

// serveRaw answers one connection after another with response, byte for byte:
// httptest writes the status line itself.
func serveRaw(t *testing.T, response string) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, _ = conn.Read(make([]byte, 4096))
				_, _ = conn.Write([]byte(response))
			}()
		}
	}()

	return "http://" + listener.Addr().String() + "/v1/" + rpcKey
}

func refusedPort(t *testing.T) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	address := listener.Addr().String()
	_ = listener.Close()

	return "http://user:" + rpcKey + "@" + address + "/v1/" + rpcKey
}

func TestEndpointErrorsLeaveOutTheConfiguredURL(t *testing.T) {
	t.Parallel()

	const body = "body-of-the-answer"
	forbidden := func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, body, http.StatusForbidden)
	}

	tests := []struct {
		name   string
		rpcURL func(*testing.T) string
		call   func(*CredentialRegistry) error
		want   string
	}{
		{"http 403, receipt", func(t *testing.T) string { return serveRPC(t, forbidden) }, byTx, "the node answered 403 Forbidden"},
		{"http 403, eth_call", func(t *testing.T) string { return serveRPC(t, forbidden) }, ethCall, "the node answered 403 Forbidden"},
		{"status line of 1 MiB", func(t *testing.T) string {
			return serveRaw(t, "HTTP/1.1 500 "+strings.Repeat("x", 1<<20)+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}, byTx, "the node answered 500 xxx"},
		{"refused port", refusedPort, byTx, "connection refused"},
		{"refused port, eth_call", refusedPort, ethCall, "connection refused"},
		{"no scheme, so an IPC path", func(*testing.T) string { return "rpc.example.test/v1/" + rpcKey }, byTx, "IPC socket: "},
		{"a URL that does not parse", func(*testing.T) string { return "ws://user:" + rpcKey + "%zz@rpc.example.test" }, byTx, "the URL is not valid"},
		{"a key where the scheme belongs", func(*testing.T) string { return rpcKey + ":@rpc.example.test/v1" }, byTx, "the RPC URL does not start with http://"},
		{"a key before a path", func(*testing.T) string { return rpcKey + ":/v1" }, byTx, "the RPC URL does not start with http://"},
		{"a redirect that does not parse", func(t *testing.T) string {
			return serveRPC(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "https://rpc.example.test:bad"+r.URL.Path)
				w.WriteHeader(http.StatusTemporaryRedirect)
			})
		}, byTx, "redirects to a URL that is not valid"},
		{"a status with an escape character", func(t *testing.T) string {
			return serveRaw(t, "HTTP/1.1 500 \x1b[31mred\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}, byTx, `the node answered 500 \u001b[31mred`},
		{"a scheme the client does not know", func(*testing.T) string { return "ftp://rpc.example.test/v1/" + rpcKey }, byTx, "the RPC URL does not start with http://"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			text := endpointFailure(t, tc.rpcURL(t), tc.call).Error()
			if len(text) > maxErrorText {
				t.Fatalf("the error has %d bytes", len(text))
			}
			for _, secret := range []string{rpcKey, body} {
				if strings.Contains(text, secret) {
					t.Errorf("the error shows %q: %s", secret, text)
				}
			}
			if !strings.Contains(text, tc.want) {
				t.Errorf("the error does not say %q: %s", tc.want, text)
			}
		})
	}
}

// What the node says itself is shown, because an operator needs "execution
// reverted", but it stays one quoted, bounded value.
func TestJSONRPCErrorIsQuotedAndCut(t *testing.T) {
	t.Parallel()

	message := "execution reverted\nlevel=info msg=forged " + strings.Repeat("y", 1<<20)
	for name, call := range map[string]func(*CredentialRegistry) error{"receipt": byTx, "eth_call": ethCall} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := endpointFailure(t, serveRPC(t, jsonRPCError(message)), call)
			text := err.Error()
			if !strings.Contains(text, `JSON-RPC error -32000: "execution reverted\nlevel=info`) {
				t.Errorf("the error does not quote the node: %.300s", text)
			}
			if strings.Contains(text, "\n") || len(text) > maxErrorText {
				t.Errorf("the error has %d bytes, line breaks: %d", len(text), strings.Count(text, "\n"))
			}

			var rpcErr rpc.Error
			if !errors.As(err, &rpcErr) || rpcErr.ErrorCode() != -32000 {
				t.Errorf("the node's error is not in the chain: %.300s", text)
			}
		})
	}
}

// The words change, the chain does not: a caller that branches on the cause
// keeps working.
func TestEndpointErrorsKeepTheirCause(t *testing.T) {
	t.Parallel()

	var httpErr rpc.HTTPError
	err := endpointFailure(t, serveRPC(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "busy", http.StatusTooManyRequests)
	}), byTx)
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusTooManyRequests {
		t.Errorf("rpc.HTTPError is not in the chain: %v", err)
	}

	var urlErr *url.Error
	if err := endpointFailure(t, refusedPort(t), byTx); !errors.As(err, &urlErr) {
		t.Errorf("*url.Error is not in the chain: %v", err)
	}
}

func TestErrorTextsCutALongAddress(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("z", 1<<20)
	leaf := hexOf(mkLeaf(0x01))
	registry, err := NewCredentialRegistry("http://127.0.0.1:1", registryAddress.Hex())
	if err != nil {
		t.Fatalf("NewCredentialRegistry: %v", err)
	}
	defer registry.Close()

	calls := map[string]func() error{
		"contractAddress": func() error { _, err := NewCredentialRegistry("http://127.0.0.1:1", long); return err },
		"alsoTrust":       func() error { _, err := NewCredentialRegistry("http://127.0.0.1:1", "", long); return err },
		"issuer":          func() error { return (&VerifyRequest{IssuerAddress: long, Leaf: leaf}).Validate() },
		"pinned contract": func() error {
			return (&VerifyByTxRequest{IssuerAddress: issuerAddress.Hex(), Leaf: leaf, TxHash: leaf, ContractAddress: long}).Validate()
		},
		"GetTreeRoot": func() error { _, err := registry.GetTreeRoot(context.Background(), long, 1); return err },
		"HasTree":     func() error { _, err := registry.HasTree(context.Background(), long, 1); return err },
		"leaf":        func() error { return (&VerifyRequest{IssuerAddress: issuerAddress.Hex(), Leaf: long}).Validate() },
	}
	for name, call := range calls {
		err := call()
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if text := fmt.Sprint(err); len(text) > maxErrorText {
			t.Errorf("%s: the error has %d bytes", name, len(text))
		}
	}
}
