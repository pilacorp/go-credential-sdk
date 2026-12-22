package sdjwt

import (
	"errors"
	"fmt"
	"strings"

	josesdjwt "github.com/pilacorp/go-credential-sdk/jose/sdjwt"
)

// ErrParentDisclosureNotSelected is what a *ParentDisclosureError unwraps to.
var ErrParentDisclosureNotSelected = errors.New("a selected disclosure is inside a concealed claim whose disclosure is not selected")

// ParentDisclosureError refuses a selection that holds disclosures without
// the disclosures of the concealed claims they are nested in (RFC 9901 §7.2:
// the Holder checks each selected digest is reachable). The Present methods
// of vc and vp return it. Disclosure is the first such selected disclosure.
// Missing lists every disclosure the selection lacks, as encoded
// disclosures, without repeats: Disclosure's chain first, innermost first,
// then those of later selected disclosures. An application can show the
// holder what adding them reveals and present again.
type ParentDisclosureError struct {
	Disclosure string
	Missing    []string
}

func (e *ParentDisclosureError) Error() string {
	labels := make([]string, len(e.Missing))
	for i, m := range e.Missing {
		labels[i] = disclosureLabel(m)
	}
	return fmt.Sprintf("disclosure %s is inside a concealed claim that is not selected; select %d more disclosure(s), %s, which reveals their other members",
		disclosureLabel(e.Disclosure), len(e.Missing), strings.Join(labels, ", "))
}

// Unwrap returns ErrParentDisclosureNotSelected, for errors.Is.
func (e *ParentDisclosureError) Unwrap() error { return ErrParentDisclosureNotSelected }

// disclosureLabel names the claim of an encoded disclosure for an error text.
func disclosureLabel(encoded string) string {
	d, err := josesdjwt.ParseDisclosure(encoded)
	switch {
	case err != nil:
		return "(unreadable)"
	case d.ArrayElement:
		return "(an array element)"
	}
	return fmt.Sprintf("%.64q", d.Name)
}
