package verificationmethod

import (
	"fmt"
	"runtime"
	"slices"
	"testing"
	"time"
)

// secp256k1Generator is the generator of secp256k1, compressed (SEC 2 §2.4.1).
const secp256k1Generator = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

// One expired entry ends its id, so further ones are not kept beside the key to choose.
func TestSelectLatestActiveVMForPurpose_KeepsOneExpiredEntryPerID(t *testing.T) {
	const did, more = "did:example:s", 1000
	past := time.Unix(0, 0)
	allocated := func(expired int) uint64 {
		doc := &DIDDocument{ID: did, AssertionMethod: []string{"#k"}, VerificationMethod: append(
			slices.Repeat([]VerificationMethodEntry{{ID: "#old", Expires: &past}}, expired),
			VerificationMethodEntry{ID: "#k", Type: "EcdsaSecp256k1VerificationKey2019", Controller: did, PublicKeyHex: secp256k1Generator})}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		vm, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod")
		runtime.ReadMemStats(&after)
		if err != nil || vm.ID != did+"#k" {
			t.Fatalf("got %v, %v", vm, err)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	allocated(1) // whatever is set up once
	if one, many := allocated(1), allocated(1+more); many > one+200*more {
		t.Errorf("%d more expired entries of one id add %d bytes, want none of them kept", more, many-one)
	}
}

// Each key is judged beside the dated entries of its own id, not beside all of them: a document 8 times as long
// takes about 8 times as long to choose from, where comparing every key with every entry would take over 50 times.
// The two documents are measured in turn, so a busy machine slows both.
func TestSelectLatestActiveVMForPurpose_ReadsTheDatedEntriesOnce(t *testing.T) {
	const did = "did:example:s"
	past := time.Unix(0, 0)
	document := func(keys int) *DIDDocument {
		doc := &DIDDocument{ID: did}
		for i := range keys {
			id := fmt.Sprintf("#key-%d", i)
			doc.VerificationMethod = append(doc.VerificationMethod, VerificationMethodEntry{ID: id}, VerificationMethodEntry{ID: "#old" + id, Expires: &past})
			doc.AssertionMethod = append(doc.AssertionMethod, id)
		}
		return doc
	}
	docs := []*DIDDocument{document(500), document(4000)}
	best := []time.Duration{time.Hour, time.Hour}
	for range 10 {
		for i, doc := range docs {
			start := time.Now()
			if _, err := SelectLatestActiveVMForPurpose(doc, "assertionMethod"); err != nil {
				t.Fatal(err)
			}
			best[i] = min(best[i], time.Since(start))
		}
	}
	if best[1] > 35*best[0] {
		t.Errorf("500 keys take %v and 4000 take %v, want about 8 times as long", best[0], best[1])
	}
}
