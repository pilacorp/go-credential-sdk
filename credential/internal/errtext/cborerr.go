package errtext

import (
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// CBOR words err, a failure to decode CBOR another party wrote, after what was
// being decoded. cbor.DupMapKeyError prints the key raw, so the key is quoted
// and clipped here; any other error is held to one line. The cbor error stays
// reachable through errors.As.
func CBOR(what string, err error) error {
	var dup *cbor.DupMapKeyError
	if errors.As(err, &dup) {
		return Reworded(fmt.Sprintf("%s: duplicate map key %q at entry %d", what, Clip(fmt.Sprint(dup.Key)), dup.Index), err)
	}
	return fmt.Errorf("%s: %w", what, OneLine(err))
}
