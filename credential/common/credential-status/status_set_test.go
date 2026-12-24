package credentialstatus

import (
	"errors"
	"testing"
)

func TestStatusListCheck_ErrStatusSet(t *testing.T) {
	list := &StatusList{bits: []byte{0b0100_0000}, purpose: "revocation", msbFirst: true}
	if err := list.Check(0); err != nil {
		t.Errorf("a clear bit: %v", err)
	}
	err := list.Check(1)
	if !errors.Is(err, ErrStatusSet) || err.Error() != `credential status is set for purpose "revocation"` {
		t.Errorf("a set bit: err = %v, want ErrStatusSet naming the purpose", err)
	}
	for _, kind := range errorKinds {
		if errors.Is(err, kind) {
			t.Errorf("a set bit wraps %v, which says the status could not be read", kind)
		}
	}
	if err := list.Check(8); !errors.Is(err, ErrRange) || errors.Is(err, ErrStatusSet) {
		t.Errorf("past the end: err = %v, want ErrRange alone", err)
	}
}
