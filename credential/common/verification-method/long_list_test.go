package verificationmethod

import (
	"slices"
	"strings"
	"testing"
)

// A document can repeat one short reference thousands of times beside a long id of its own. The id
// is taken apart once for the whole list and no reference is joined to it. Both allocate, so the
// allocations each further reference adds show it without a clock: none. Nor does a method that the
// purpose does not list add one.
func TestSelectLatestActiveVMForPurpose_ReadsTheDocumentIDOnce(t *testing.T) {
	did := "did:example:" + strings.Repeat("a", 100)
	key := VerificationMethodEntry{ID: "#k", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did,
		PublicKeyHex: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"} // the generator of secp256k1, SEC 2 §2.4.1
	const more = 1000
	for name, document := range map[string]func(references int) *DIDDocument{
		"listed": func(n int) *DIDDocument {
			return &DIDDocument{ID: did, VerificationMethod: []VerificationMethodEntry{key, {ID: "#other"}}, AssertionMethod: slices.Repeat([]string{"#k"}, n)}
		},
		"beside unlisted methods": func(n int) *DIDDocument {
			return &DIDDocument{ID: did, VerificationMethod: append(slices.Repeat([]VerificationMethodEntry{{ID: "#other"}}, n), key), AssertionMethod: []string{"#k"}}
		},
		"embedded": func(n int) *DIDDocument {
			return &DIDDocument{ID: did, AssertionMethod: slices.Repeat([]string{"#k"}, n),
				embedded: map[string]embeddedMethods{"assertionMethod": {did, map[string]embeddedMethod{"#k": {key, 0}}}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			count := func(references int) float64 {
				doc := document(references)
				return testing.AllocsPerRun(3, func() {
					if vm, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod"); err != nil || vm.ID != did+"#k" {
						t.Fatalf("got %v, %v", vm, err)
					}
				})
			}
			if got := (count(1+more) - count(1)) / more; got > 0.5 {
				t.Errorf("each further entry adds %.1f allocations, want 0", got)
			}
		})
	}
}
