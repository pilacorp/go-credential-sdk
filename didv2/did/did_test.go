package did

import (
	"strings"
	"testing"
)

// DID Core 1.0 §5.2: the id of a method MUST be a DID URL, whose path, query and
// fragment take the characters of RFC 3986 §3.3 to §3.5.
func TestAMethodIDThatIsNoDIDURLIsRefused(t *testing.T) {
	for _, id := range []string{
		"#key 2", "#a[0]", "#a%2", "#a%", "#a%zz", "#a%0z", "#a%z0", "#x#y", "#khóa", "#<x>", "#a\nb", `#a"b`, `#a\b`, "#a^b", "#a`b", "#{a}", "#a|b", "#a\x7f",
		"?a b#key-2",
	} {
		t.Run(id, func(t *testing.T) {
			refusedUnlessRevoked(t, hexVM(id, otherHex), "use a DID URL such as did:nda:0xabc#key-4", "")
			refusedUnlessRevoked(t, hexVM(id, otherHex), "is not a DID URL", "\n")
		})
	}

	t.Run("a fragment under a document id with a space", func(t *testing.T) {
		doc := docWith(VerificationMethod{Id: "#key-1", Type: secp256k1VMType, PublicKeyHex: kHex})
		doc.Id = "did:nda:0xab cd"
		if err := doc.Validate(); err == nil || !strings.Contains(err.Error(), "use a DID URL such as did:nda:0xabc#key-4") {
			t.Errorf("Validate: %v", err)
		}
		err := wantRefused(t, doc, func() error {
			_, err := doc.AddVerificationMethod(VerificationMethod{PublicKeyHex: otherHex}, nil)
			return err
		})
		if !strings.Contains(err.Error(), "is not a DID URL") {
			t.Errorf("AddVerificationMethod: %v", err)
		}
	})
}

func TestAMethodIDOfURLCharactersIsAccepted(t *testing.T) {
	for _, id := range []string{
		keysDID + "#key-9", "#key-9", "key-9", "did:other:1#key-9", keysDID + "/p/a?q=1/2?3#f",
		"#a%20b", "#%CF%83", "#%cf%83", "#-._~!$&'()*+,;=:@/?", "#azAZ09", "#",
	} {
		vm := hexVM("", otherHex)
		vm.Id = id
		for call, publish := range publishCalls(vm) {
			if _, err := publish(); err != nil {
				t.Errorf("%s of %q: %v", call, id, err)
			}
		}
	}
}
