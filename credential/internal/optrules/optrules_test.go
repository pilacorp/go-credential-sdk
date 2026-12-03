package optrules

import (
	"errors"
	"testing"
)

var errExtra = errors.New("extra")

func TestCheck(t *testing.T) {
	table := Table[int]{
		Kind: "thing",
		Rules: []Rule[int]{
			{Options: []string{"A"}, Set: func(o int) bool { return o == 1 }, Entries: []Entry{Sign}, Formats: []Format{JOSE}, Why: "first"},
			{Options: []string{"A"}, Set: func(o int) bool { return o == 1 }, Why: "anywhere else", Err: errExtra},
		},
	}
	for _, tc := range []struct {
		name    string
		opt     int
		at      Entry
		f       Format
		want    string // "" means accepted
		wantErr error
	}{
		{"option not set passes", 0, Sign, JOSE, "", nil},
		{"first matching row wins", 1, Sign, JOSE, "A cannot be used when signing a VC-JOSE-COSE thing: first", nil},
		{"nil entries and formats match every call", 1, Verify, JSONLD, "A cannot be used when parsing or verifying a JSON-LD thing: anywhere else", errExtra},
	} {
		err := table.Check(tc.opt, tc.at, tc.f)
		if tc.want == "" {
			if err != nil {
				t.Errorf("%s: err = %v, want nil", tc.name, err)
			}
			continue
		}
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
			continue
		}
		if !errors.Is(err, ErrNotApplicable) {
			t.Errorf("%s: err does not wrap ErrNotApplicable", tc.name)
		}
		if got := errors.Is(err, errExtra); got != (tc.wantErr != nil) {
			t.Errorf("%s: errors.Is(err, errExtra) = %v", tc.name, got)
		}
	}
}
