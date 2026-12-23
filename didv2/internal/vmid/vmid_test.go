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
