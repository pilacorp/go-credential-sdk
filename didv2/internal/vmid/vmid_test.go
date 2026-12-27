package vmid

import "testing"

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
