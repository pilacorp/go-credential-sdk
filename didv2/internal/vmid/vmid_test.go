package vmid

import (
	"strings"
	"testing"
)

func TestAbsolute(t *testing.T) {
	for id, want := range map[string]string{
		"#key-1":             "did:nda:0xab#key-1",
		"did:nda:0xab#key-1": "did:nda:0xab#key-1",
		"did:other#key-1":    "did:other#key-1",
		"key-1":              "key-1",
		"":                   "",
	} {
		if got := Absolute("did:nda:0xab", id); got != want {
			t.Errorf("Absolute(%q) = %q, want %q", id, got, want)
		}
	}
}

// Ids of one document, and the number a key gets when it is added to a published
// document (next) and when a new document is made (free).
func TestKeyNumbers(t *testing.T) {
	const did = "did:nda:0xab"
	for name, tc := range map[string]struct {
		ids        []string
		next, free string
	}{
		"no method":                {nil, "#key-1", "#key-1"},
		"one":                      {[]string{did + "#key-1"}, "#key-2", "#key-2"},
		"in a row":                 {[]string{did + "#key-1", did + "#key-2"}, "#key-3", "#key-3"},
		"a gap":                    {[]string{did + "#key-1", did + "#key-9"}, "#key-10", "#key-2"},
		"a gap further on":         {[]string{did + "#key-4", did + "#key-2", did + "#key-1"}, "#key-5", "#key-3"},
		"relative ids":             {[]string{"#key-1", "#key-2"}, "#key-3", "#key-3"},
		"another name":             {[]string{did + "#key-1", did + "#auth"}, "#key-2", "#key-2"},
		"the number of another id": {[]string{did + "#key-1", did + "#key-02"}, "#key-3", "#key-2"},
		"an id in another case":    {[]string{did + "#key-1", did + "#KEY-2"}, "#key-2", "#key-3"},
		"another DID":              {[]string{did + "#key-1", "did:nda:0xcd#key-2"}, "#key-2", "#key-2"},
	} {
		if got := NextKey(did, tc.ids); got != did+tc.next {
			t.Errorf("%s: NextKey = %q, want %q", name, got, did+tc.next)
		}
		if got := FirstFreeKey(did, tc.ids); got != did+tc.free {
			t.Errorf("%s: FirstFreeKey = %q, want %q", name, got, did+tc.free)
		}
	}
}

// A DID in another case is the same document to the attribute records.
func TestFirstFreeKeyComparesTheDIDWithoutCase(t *testing.T) {
	ids := []string{"#key-1", "did:nda:0xab#key-2"}
	if got, want := FirstFreeKey("did:nda:0xAB", ids), "did:nda:0xAB#key-3"; got != want {
		t.Errorf("FirstFreeKey = %q, want %q", got, want)
	}
}

// Two ids have one Short exactly when they have one Absolute, whatever a document writes: every
// text of up to 4 of the characters that matter. The absolute id is joined here by hand.
func TestShort(t *testing.T) {
	absolute := func(did, id string) string {
		if strings.HasPrefix(id, "#") {
			return did + id
		}

		return id
	}
	texts := []string{""}
	for from, length := 0, 0; length < 4; length++ {
		to := len(texts)
		for _, s := range texts[from:to] {
			texts = append(texts, s+"#", s+"a", s+"b")
		}

		from = to
	}

	for _, did := range []string{"", "a", "ab", "#", "a#", "#a", "a#b"} {
		for _, a := range texts {
			for _, b := range texts {
				if got, want := Short(did, a) == Short(did, b), absolute(did, a) == absolute(did, b); got != want {
					t.Fatalf("in %q, %q and %q have one Short: %v, want %v", did, a, b, got, want)
				}
			}
		}
	}
}
