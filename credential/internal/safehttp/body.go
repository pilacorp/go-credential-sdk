package safehttp

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"
)

// Deadline is when c gives up on a request sent after this call, or zero when c
// sets no Timeout. ReadBody needs it because net/http keeps it to itself.
func Deadline(c *http.Client) time.Time {
	if c.Timeout <= 0 {
		return time.Time{}
	}
	return time.Now().Add(c.Timeout)
}

// ReadBody reads the body of the answer to a request made with ctx by a client
// whose Deadline is clientDeadline. It reads one byte past limit, so that a
// caller can tell a longer body from one at the limit.
//
// A body that ends once either deadline has passed, or ctx is cancelled, is an
// error, since it may be only the part that arrived: a server that ends a chunked
// answer because its client left can end it in the regular way, and net/http then
// reports no error. A whole body that ends just past the deadline is refused too.
// One longer than limit is returned all the same: it is too long, cut off or not.
func ReadBody(ctx context.Context, clientDeadline time.Time, body io.Reader, limit int64) ([]byte, error) {
	most := limit
	if most < math.MaxInt64 {
		most++
	}
	data, err := io.ReadAll(io.LimitReader(body, most))
	switch {
	case err != nil:
		return nil, err
	case int64(len(data)) > limit:
		return data, nil
	case ctx.Err() != nil:
		return nil, context.Cause(ctx)
	case !clientDeadline.IsZero() && !time.Now().Before(clientDeadline):
		return nil, fmt.Errorf("%w (Client.Timeout exceeded while reading body)", context.DeadlineExceeded)
	}
	return data, nil
}
