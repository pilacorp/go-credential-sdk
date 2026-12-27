// Package optrules holds where a credential or presentation option may be
// used. vc and vp share one option type across building, signing and
// verifying, so an option given where it cannot take effect would otherwise
// be dropped in silence. Each package lists its refusals in one Table, and
// every public entry checks the options against it before doing any work.
package optrules

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/pilacorp/go-credential-sdk/jose"
)

// ErrNotApplicable is wrapped by every refusal a Table returns.
var ErrNotApplicable = errors.New("option does not apply here")

// RefuseNil refuses a nil option, wrapping jose.ErrInvalidArgument. An option is
// a function, so applying a nil one panics, and skipping it drops a check the
// caller may believe it asked for. Every reader of options in credential calls
// it before it applies one.
func RefuseNil[O ~func(T), T any](opts []O) error {
	for _, opt := range opts {
		if opt == nil {
			return fmt.Errorf("%w: a nil %T was passed: pass an option, or leave it out", jose.ErrInvalidArgument, opt)
		}
	}
	return nil
}

// Entry is the kind of call an option reaches.
type Entry uint8

const (
	// Build is a constructor: New*Credential, New*Presentation.
	Build Entry = iota + 1
	// Sign is a call where the SDK signs: AddProof, AddProofByProvider.
	Sign
	// Attach is AddCustomProof: a signature made outside the SDK is attached.
	Attach
	// Verify is Parse* and Verify.
	Verify
)

func (e Entry) String() string {
	switch e {
	case Build:
		return "Build"
	case Sign:
		return "Sign"
	case Attach:
		return "Attach"
	case Verify:
		return "Verify"
	}
	return fmt.Sprintf("Entry(%d)", uint8(e))
}

// phrase is e as the refusal text reads it, before "a <format> <kind>".
func (e Entry) phrase() string {
	switch e {
	case Build:
		return "when building"
	case Sign:
		return "when signing"
	case Attach:
		return "when attaching a signature made outside the SDK to"
	case Verify:
		return "when parsing or verifying"
	}
	return fmt.Sprintf("at entry %d of", uint8(e))
}

// Format is the securing format of the credential or presentation.
type Format uint8

const (
	// JSONLD is a JSON-LD document secured with Data Integrity proofs.
	JSONLD Format = iota + 1
	// JWT11 is a VC Data Model 1.1 JWT.
	JWT11
	// JOSE is VC-JOSE-COSE: vc+jwt, vc+sd-jwt, vp+jwt, vp+sd-jwt.
	JOSE
	// COSE is VC-JOSE-COSE §3.3: vc+cose, vp+cose.
	COSE
)

func (f Format) String() string {
	switch f {
	case JSONLD:
		return "JSON-LD"
	case JWT11:
		return "VCDM 1.1 JWT"
	case JOSE:
		return "VC-JOSE-COSE"
	case COSE:
		return "COSE_Sign1"
	}
	return fmt.Sprintf("format %d", uint8(f))
}

// Rule refuses an option at the entries and formats it lists. A nil Entries
// or Formats means every entry or every format. One option may have several
// rules, each with its own reason.
type Rule[O any] struct {
	Options []string     // the options' names as the caller writes them, or a family (WithSD*)
	Set     func(O) bool // whether the caller passed the option
	Entries []Entry
	Formats []Format
	Why     string // why it cannot apply there, and what to do instead
	Err     error  // a further sentinel the refusal wraps; may be nil
}

// Table is one package's rules. Kind names what the package builds
// ("credential", "presentation") in the error text.
type Table[O any] struct {
	Kind  string
	Rules []Rule[O]
}

// Check returns the refusal of the first rule, in table order, that o breaks
// at this entry and format, or nil. Options without a rule pass.
func (t Table[O]) Check(o O, at Entry, f Format) error {
	for _, r := range t.Rules {
		if r.Entries != nil && !slices.Contains(r.Entries, at) {
			continue
		}
		if r.Formats != nil && !slices.Contains(r.Formats, f) {
			continue
		}
		if !r.Set(o) {
			continue
		}
		return &refusal{text: fmt.Sprintf("%s cannot be used %s a %s %s: %s", r.name(), at.phrase(), f, t.Kind, r.Why), err: r.Err}
	}
	return nil
}

// name lists the rule's options as a sentence does: "A", "A or B",
// "A, B or C".
func (r Rule[O]) name() string {
	n := len(r.Options)
	if n < 2 {
		return strings.Join(r.Options, "")
	}
	return strings.Join(r.Options[:n-1], ", ") + " or " + r.Options[n-1]
}

type refusal struct {
	text string
	err  error
}

func (r *refusal) Error() string { return r.text }

func (r *refusal) Unwrap() []error {
	if r.err == nil {
		return []error{ErrNotApplicable}
	}
	return []error{ErrNotApplicable, r.err}
}
