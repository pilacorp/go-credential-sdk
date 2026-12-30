package verificationmethod

import (
	"slices"
	"strings"
	"testing"
)

// A DID document of one megabyte can repeat one reference 100,000 times beside an id of
// 30,000 characters. The id is taken apart once for the whole list, not once for each reference;
// what each reference still costs is the absolute id made of it. Taking the id apart allocates, so
// the allocations each further reference adds show it without a clock: one, for the absolute id,
// each time the list is read.
func TestSelectLatestActiveVMForPurpose_ReadsTheDocumentIDOnce(t *testing.T) {
	did := "did:example:" + strings.Repeat("a", 100)
	key := VerificationMethodEntry{ID: "#k", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did,
		PublicKeyHex: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"} // the generator of secp256k1, SEC 2 §2.4.1
	const more = 1000
	for name, tc := range map[string]struct {
		doc   func(references int) *DIDDocument
		reads float64 // times the choice reads the list
	}{
		"listed": {func(n int) *DIDDocument {
			return &DIDDocument{ID: did, VerificationMethod: []VerificationMethodEntry{key, {ID: "#other"}}, AssertionMethod: slices.Repeat([]string{"#k"}, n)}
		}, 1},
		"embedded": {func(n int) *DIDDocument {
			return &DIDDocument{ID: did, AssertionMethod: slices.Repeat([]string{"#k"}, n),
				embedded: map[string]map[string]VerificationMethodEntry{"assertionMethod": {did + "#k": key}}}
		}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			count := func(references int) float64 {
				doc := tc.doc(references)
				return testing.AllocsPerRun(3, func() {
					if vm, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod"); err != nil || vm.ID != did+"#k" {
						t.Fatalf("got %v, %v", vm, err)
					}
				})
			}
			if got := (count(1+more) - count(1)) / more; got > tc.reads+0.5 {
				t.Errorf("each further reference adds %.1f allocations, want %.0f", got, tc.reads)
			}
		})
	}
}
