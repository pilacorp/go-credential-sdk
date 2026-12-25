package errtext

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestWithoutURL(t *testing.T) {
	const key = "s3cret-api-key"
	cause := errors.New("connection refused")
	inside := &url.Error{Op: "Get", URL: "https://token.example.test/" + key, Err: cause}
	badURL := "ws://user:" + key + "%zz@h"
	_, parse := url.Parse(badURL) //nolint:staticcheck // the URL is wrong on purpose
	if parse == nil {
		t.Fatal("test setup: the URL parses")
	}

	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"plain":              {inside, "connection refused"},
		"wrapped":            {fmt.Errorf("asking %s: %w", key, inside), "connection refused"},
		"one inside another": {&url.Error{Op: "Post", URL: "https://h/" + key, Err: inside}, "connection refused"},
		"wrapped between two": {&url.Error{Op: "Post", URL: "https://h/" + key,
			Err: fmt.Errorf("token from %s: %w", key, inside)}, "connection refused"},
		"bad redirect": {&url.Error{Op: "Get", URL: "https://h/" + key,
			Err: errors.New(`failed to parse Location header "https://h:bad/` + key + `": parse`)}, "the answer redirects to a URL that is not valid"},
		"key as the scheme": {&url.Error{Op: "Get", URL: key + ":/v3",
			Err: errors.New(`unsupported protocol scheme "` + key + `"`)}, "the URL does not start with http:// or https://"},
		"parse":              {parse, "the URL is not valid"},
		"parse in a request": {&url.Error{Op: "Get", URL: "https://h/" + key, Err: parse}, "the URL is not valid"},
	} {
		got := WithoutURL(tc.err)
		if got.Error() != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		var urlErr *url.Error
		if !errors.Is(got, tc.err) || !errors.As(got, &urlErr) {
			t.Errorf("%s: the cause is not in the chain", name)
		}
	}

	if got := WithoutURL(cause); got.Error() != cause.Error() || !errors.Is(got, cause) {
		t.Errorf("with no URL: %q", got)
	}
	if got := WithoutURL(errors.New("bye\nlevel=error msg=forged")).Error(); got != `bye\u000alevel=error msg=forged` {
		t.Errorf("a line break is not escaped: %q", got)
	}
	if got := WithoutURL(errors.New(strings.Repeat("x", 1<<20))).Error(); len(got) != MaxValue+len("...") {
		t.Errorf("a long text is %d bytes", len(got))
	}
}

func TestOneLine(t *testing.T) {
	if OneLine(nil) != nil {
		t.Error("nil became an error")
	}
	long := strings.Repeat("é", 512) // 1024 bytes
	for name, tc := range map[string]struct{ text, want string }{
		"short":             {"expand: tên không hợp lệ", "expand: tên không hợp lệ"},
		"at the limit":      {long, long},
		"over the limit":    {long + "x", strings.Repeat("é", 128) + "..."},
		"a line break":      {"a\nlevel=error", `a\u000alevel=error`},
		"a terminal escape": {"\x1b[31m", `\u001b[31m`},
	} {
		err := errors.New(tc.text)
		got := OneLine(err)
		if got.Error() != tc.want || !errors.Is(got, err) {
			t.Errorf("%s: %.60q, want %.60q with its cause", name, got, tc.want)
		}
	}
}
