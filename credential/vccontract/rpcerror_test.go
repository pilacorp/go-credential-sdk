package vccontract

import (
	"crypto/x509"
	"errors"
	"io/fs"
	"strings"
	"testing"
)

// A *fs.PathError is about the IPC endpoint only when the client returns it as it
// is, as go-winio does for a pipe. One deeper down is about another file.
func TestRPCErrorTellsAPipeFromAnotherFile(t *testing.T) {
	t.Parallel()

	pipe := &fs.PathError{Op: "open", Path: `\\.\pipe\` + rpcKey, Err: errors.New("no such pipe")}
	if got := rpcError(pipe); got.Error() != "IPC socket: no such pipe" || !errors.Is(got, pipe) {
		t.Errorf("a pipe: %q", got)
	}

	roots := x509.SystemRootsError{Err: &fs.PathError{Op: "open", Path: "/etc/ssl/cert.pem", Err: fs.ErrNotExist}}
	if got := rpcError(roots).Error(); !strings.Contains(got, "x509: ") || strings.Contains(got, "IPC") {
		t.Errorf("a CA file: %q", got)
	}
}

// What checkScheme refuses is in TestEndpointErrorsLeaveOutTheConfiguredURL.
func TestCheckSchemeAllowsWhatTheClientDials(t *testing.T) {
	t.Parallel()

	for _, rpcURL := range []string{
		"http://node.example", "https://node.example/v3", "HTTPS://node.example", "ws://node.example",
		"wss://node.example", "stdio://", "/run/geth.ipc", ":not a URL",
	} {
		if err := checkScheme(rpcURL); err != nil {
			t.Errorf("checkScheme(%q) = %v", rpcURL, err)
		}
	}
}
