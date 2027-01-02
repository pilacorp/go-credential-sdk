package did

import (
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A document writes an id of its own as "#k", which costs nothing of the length of its DID.
// Checking it must not either: a longer DID may add a few copies of itself, not one for each entry.
func TestDIDDocument_ReadsRelativeIDsWithoutACopyOfTheDID(t *testing.T) {
	const methods, more, copies = 500, 200000, 50 // under -race a pool drops what it holds by chance: more than that by far
	document := func(length int) *DIDDocument {
		doc := &DIDDocument{Id: "did:example:" + strings.Repeat("a", length), Controller: "did:example:issuer"}
		for i := range methods {
			id := "#" + strconv.Itoa(i)
			doc.VerificationMethod = append(doc.VerificationMethod, VerificationMethod{Id: id, Type: "EcdsaSecp256k1VerificationKey2019",
				Controller: "did:example:issuer", PublicKeyHex: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}) // the generator of secp256k1, SEC 2 §2.4.1
			doc.Authentication = append(doc.Authentication, id)
		}
		return doc
	}
	for name, read := range map[string]func(*DIDDocument) bool{
		"Validate":               func(d *DIDDocument) bool { return d.Validate() == nil },
		"FindVerificationMethod": func(d *DIDDocument) bool { return d.FindVerificationMethod("#499") != nil },
		"purposesOf": func(d *DIDDocument) bool {
			return slices.Equal(d.purposesOf([]int{methods - 1}), []VerificationPurpose{PurposeAuthentication})
		},
		"addRefNormalized": func(d *DIDDocument) bool {
			return len(addRefNormalized(slices.Repeat([]string{"#1"}, methods), "#1", d.Id)) == 1
		},
		"removeRefNormalized": func(d *DIDDocument) bool {
			return len(removeRefNormalized(slices.Repeat([]string{"#1"}, methods), "#1", d.Id)) == 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			allocated := func(length int) uint64 {
				doc := document(length)
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				ok := read(doc)
				runtime.ReadMemStats(&after)
				if !ok {
					t.Fatal("the document does not read as it was written")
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
