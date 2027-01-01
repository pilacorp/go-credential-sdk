package compactform

import (
	"fmt"
	"slices"
	"strings"
)

// place is where a walk stands: the member or array element it entered last, and
// the place it entered it from. The walks pass it down and only an error writes
// it out (String). The names come from the document, and a path written for each
// value would copy a long one for every member below it.
type place struct {
	parent *place
	name   string // of the member
	index  int    // of the array element, -1 for a member
}

// document is the place every walk starts from.
var document *place

func (p *place) member(name string) *place { return &place{parent: p, name: name, index: -1} }

func (p *place) element(i int) *place { return &place{parent: p, index: i} }

// String returns the path, such as a[0].b, and "" for the document.
func (p *place) String() string {
	var steps []*place
	for ; p != document; p = p.parent {
		steps = append(steps, p)
	}
	var b strings.Builder
	for _, s := range slices.Backward(steps) {
		if s.index >= 0 {
			fmt.Fprintf(&b, "[%d]", s.index)
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(s.name)
	}
	return b.String()
}
