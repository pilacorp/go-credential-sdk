package vccontract

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
)

// These tests shorten rpcTimeout, so none of them runs in parallel.
func shortenRPCTimeout(t *testing.T, d time.Duration) {
	t.Helper()

	before := rpcTimeout
	rpcTimeout = d
	t.Cleanup(func() { rpcTimeout = before })
}

// silentEndpoint accepts connections and never answers one.
func silentEndpoint(t *testing.T) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	done := make(chan struct{})
	t.Cleanup(func() { close(done); _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { <-done; _ = conn.Close() }()
		}
	}()

	return listener.Addr().String()
}

// inTime fails the test when call has not returned long after the timeout.
func inTime(t *testing.T, call func() error) error {
	t.Helper()

	result := make(chan error, 1)
	go func() { result <- call() }()

	select {
	case err := <-result:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the call did not end")

		return nil
	}
}

func TestASilentEndpointEndsEveryCall(t *testing.T) {
	shortenRPCTimeout(t, 50*time.Millisecond)
	address := silentEndpoint(t)

	registry, err := NewCredentialRegistry("http://"+address, registryAddress.Hex())
	if err != nil {
		t.Fatalf("NewCredentialRegistry: %v", err)
	}
	defer registry.Close()

	for name, call := range map[string]func() error{
		"connecting": func() error {
			_, err := NewCredentialRegistry("ws://"+address, registryAddress.Hex())

			return err
		},
		"receipt":   func() error { return byTx(registry) },
		"view call": func() error { return ethCall(registry) },
	} {
		// The ws handshake ends by the deadline of the connection, an i/o timeout.
		var timeout net.Error
		if err := inTime(t, call); !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Errorf("%s: err = %v, want a timeout", name, err)
		} else if name != "connecting" && !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: err = %v, want DeadlineExceeded", name, err)
		}
	}
}

// deadlineSource records the deadline a receipt read got.
type deadlineSource struct{ got *time.Time }

func (s deadlineSource) TransactionReceipt(ctx context.Context, _ common.Hash) (*types.Receipt, error) {
	*s.got, _ = ctx.Deadline()

	return successReceipt(), nil
}

func TestTheCallersDeadlineIsKept(t *testing.T) {
	shortenRPCTimeout(t, time.Second)

	var got time.Time
	registry := newTestRegistry(t, deadlineSource{&got})
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()

	if _, err := registry.IsRootAnchored(ctx, common.Hash{}, issuerAddress, mkLeaf(0x01)); err != nil {
		t.Fatalf("IsRootAnchored: %v", err)
	}
	if want, _ := ctx.Deadline(); !got.Equal(want) {
		t.Errorf("deadline = %v, want the caller's %v", got, want)
	}
}

// A nil context has always worked in the view functions, so it goes on working.
func TestANilContextIsBackground(t *testing.T) {
	ctx, cancel := boundedContext(nil) //nolint:staticcheck // the nil is the case under test
	defer cancel()

	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
		t.Errorf("ctx = %v", ctx)
	}
}
