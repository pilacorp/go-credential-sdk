package verificationmethod

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// relativeIDs is a document of a DID of this length that embeds n methods under ids
// relative to it and names each again, twice.
func relativeIDs(t *testing.T, length, n int) *DIDDocument {
	t.Helper()
	embedded, refs := make([]string, n), make([]string, n)
	for i := range n {
		embedded[i] = fmt.Sprintf(`{"id":"#%d","type":"Multikey","controller":"did:example:other"}`, i)
		refs[i] = fmt.Sprintf(`"#%d","#%d"`, i, i)
	}
	var doc DIDDocument
	if err := json.Unmarshal([]byte(`{"id":"did:example:`+strings.Repeat("a", length)+`","assertionMethod":[`+
		strings.Join(embedded, ",")+","+strings.Join(refs, ",")+`]}`), &doc); err != nil {
		t.Fatal(err)
	}
	return &doc
}

// A document is kept while proofs are checked against it, so what it holds must grow with what it
// was read from: a longer DID may add a few copies of itself, not one for each entry.
func TestDIDDocument_HoldsNoCopyOfTheDIDPerMethod(t *testing.T) {
	const methods, more, copies = 500, 20000, 50
	heap := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	held := func(length int) int64 {
		before := heap()
		doc := relativeIDs(t, length, methods)
		after := heap()
		runtime.KeepAlive(doc)
		return after - before
	}
	held(10) // whatever is set up once
	if short, long := held(10), held(10+more); long > short+copies*more {
		t.Errorf("a DID %d bytes longer keeps %d bytes more, over %d copies of it, for %d methods", more, long-short, copies, methods)
	}
}

// Writing the document back and looking a method up join no entry to the DID either.
func TestDIDDocument_ReadsRelativeIDsWithoutACopyOfTheDID(t *testing.T) {
	const methods, more, copies = 500, 20000, 50
	for name, read := range map[string]func(*DIDDocument) error{
		"MarshalJSON": func(d *DIDDocument) error { _, err := d.MarshalJSON(); return err },
		"MethodFor":   func(d *DIDDocument) error { _, err := d.MethodFor("assertionMethod", "#499"); return err },
		"purpose":     func(d *DIDDocument) error { return EnsureVMAuthorizedForPurpose(d, "#499", "assertionMethod") },
	} {
		t.Run(name, func(t *testing.T) {
			allocated := func(length int) uint64 {
				doc := relativeIDs(t, length, methods)
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				err := read(doc)
				runtime.ReadMemStats(&after)
				if err != nil {
					t.Fatal(err)
				}
				return after.TotalAlloc - before.TotalAlloc
			}
			allocated(10) // whatever is set up once
			if short, long := allocated(10), allocated(10+more); long > short+copies*more {
				t.Errorf("a DID %d bytes longer adds %d bytes, over %d copies of it, for %d methods", more, long-short, copies, methods)
			}
		})
	}
}

// "#k" is read against the id the document has now. A method embedded under another id is
// not the one it names, and one written in full still is.
func TestDIDDocument_EmbeddedMethodAfterItsIDIsEdited(t *testing.T) {
	const method = `,"type":"Multikey","controller":"did:example:a"}`
	for _, tc := range []struct {
		written, asked string
		found          bool
	}{
		{"#k", "#k", false},
		{"did:example:a#k", "#k", false},
		{"did:example:b#k", "#k", true},
		{"did:example:b#k", "did:example:b#k", true},
	} {
		var doc DIDDocument
		if err := json.Unmarshal([]byte(`{"id":"did:example:a","assertionMethod":[{"id":"`+tc.written+`"`+method+`]}`), &doc); err != nil {
			t.Fatal(err)
		}
		doc.ID, doc.AssertionMethod = "did:example:b", []string{tc.asked}
		vm, err := doc.MethodFor("assertionMethod", tc.asked)
		if tc.found != (err == nil) || !tc.found && !errors.Is(err, ErrMethodNotFound) {
			t.Errorf("embedded %s, asked for %s: %v, %v; found, want %v", tc.written, tc.asked, vm, err, tc.found)
		}
	}
}
