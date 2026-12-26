package safehttp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Once the deadline has passed, a body within the limit may be a part of the
// real one. A longer one is over the limit either way, and its reader says so.
func TestReadBodyAfterTheDeadline(t *testing.T) {
	past := time.Now().Add(-time.Second)
	if data, err := ReadBody(t.Context(), past, strings.NewReader("abc"), 3); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("at the limit: %q, %v, want context.DeadlineExceeded", data, err)
	}
	if data, err := ReadBody(t.Context(), past, strings.NewReader("abcdef"), 3); err != nil || len(data) != 4 {
		t.Errorf("over the limit: %q, %v, want one byte past the limit and no error", data, err)
	}
}
