package legacydoc

import (
	"errors"
	"testing"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
)

const v2 = "https://www.w3.org/ns/credentials/v2"

func TestOptions(t *testing.T) {
	limits := processor.JSONLDLimits{MaxValues: 7}
	spelled := []interface{}{v2 + ".jsonld", "https://www.w3.org/ns/credentials/examples/v2.jsonld"}

	opts, got := Options(false, true, limits)
	if opts != nil || got != limits {
		t.Fatalf("Options(false) = %d opts, %+v; want no option and the limits given", len(opts), got)
	}
	if err := processor.ValidateContext(spelled, nil, got); !errors.Is(err, processor.ErrUnknownContext) {
		t.Errorf("without the option, old spellings: err = %v, want ErrUnknownContext", err)
	}

	opts, got = Options(true, true, limits)
	if len(opts) != 2 || got.MaxValues != 7 {
		t.Fatalf("Options(true) = %d opts, MaxValues %d; want WithLossyLegacyHex, WithLegacyCanonicalForm and 7", len(opts), got.MaxValues)
	}
	if err := processor.ValidateContext(spelled, nil, got); err != nil {
		t.Errorf("with the option, old spellings: %v", err)
	}
}
