package credential_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	credentialstatus "github.com/pilacorp/go-credential-sdk/credential/common/credential-status"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// cutBody answers with the start of a body, and ends it in the regular way once
// the request is over: what net/http hands on when a server that sees its client
// leave ends a chunked answer.
type cutBody struct{}

func (cutBody) RoundTrip(req *http.Request) (*http.Response, error) {
	rest := readerFunc(func([]byte) (int, error) {
		<-req.Context().Done()
		return 0, io.EOF
	})
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{}, Request: req, ContentLength: -1,
		Body: io.NopCloser(io.MultiReader(strings.NewReader(`{"id":"did:example:a"}`), rest)),
	}, nil
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// The part of a body that arrived before the deadline is never handed on as the
// body, whoever set the deadline.
func TestBodyCutOffByTheDeadlineIsAnError(t *testing.T) {
	const short = 20 * time.Millisecond
	client := &http.Client{Transport: cutBody{}}
	timed := &http.Client{Transport: cutBody{}, Timeout: short}
	soon := func() context.Context {
		ctx, cancel := context.WithTimeout(t.Context(), short)
		t.Cleanup(cancel)
		return ctx
	}
	resolve := func(ctx context.Context, c *http.Client) error {
		_, err := verificationmethod.NewHTTPResolver("https://did.example", verificationmethod.WithHTTPClient(c)).
			ResolveDocument(ctx, "did:example:a")
		return err
	}
	fetch := func(ctx context.Context, f vc.HTTPFetcher) error {
		f.MaxResponseSize = 1 << 10
		_, err := f.Fetch(ctx, vc.TemplateReference{ID: "https://template.example"})
		return err
	}
	for name, call := range map[string]func() error{
		"DID resolver, client timeout": func() error { return resolve(t.Context(), timed) },
		"DID resolver, context":        func() error { return resolve(soon(), client) },
		"template, fetcher timeout":    func() error { return fetch(t.Context(), vc.HTTPFetcher{Client: client, Timeout: short}) },
		"template, client timeout":     func() error { return fetch(t.Context(), vc.HTTPFetcher{Client: timed}) },
		"template, the shorter of two": func() error { return fetch(t.Context(), vc.HTTPFetcher{Client: timed, Timeout: time.Hour}) },
		"template, context":            func() error { return fetch(soon(), vc.HTTPFetcher{Client: client}) },
		"status list, client timeout": func() error {
			_, err := credentialstatus.NewClient(credentialstatus.WithHTTPClient(timed),
				credentialstatus.WithResolver(verificationmethod.NewStaticResolver(&verificationmethod.DIDDocument{ID: "did:example:a"}))).
				VerifyStatusList("https://status.example", "revocation", "did:example:a")
			return err
		},
	} {
		if err := call(); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %v, want context.DeadlineExceeded", name, err)
		}
	}

	// The timeout of the client keeps the text net/http gives it.
	if err := resolve(t.Context(), timed); err == nil || !strings.Contains(err.Error(), "Client.Timeout exceeded while reading body") {
		t.Errorf("client timeout: %v, want it named", err)
	}

	// A nil context is an error of net/http, with a timeout or without.
	if err := fetch(nil, vc.HTTPFetcher{Client: client, Timeout: short}); err == nil { //nolint:staticcheck // the context is nil on purpose
		t.Error("a nil context was accepted")
	}
}
