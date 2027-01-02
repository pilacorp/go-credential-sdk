package attribute_test

import (
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/pilacorp/go-credential-sdk/didv2/attribute"
	"github.com/pilacorp/go-credential-sdk/didv2/did"
)

// A record names a method by its fragment, so making one must not cost a copy of the DID
// for each method the document writes as "#k".
func TestAttributes_ReadRelativeIDsWithoutACopyOfTheDID(t *testing.T) {
	const methods, more, copies = 100, 20000, 50
	document := func(length int) *did.DIDDocument {
		id := "did:example:" + strings.Repeat("a", length)
		doc := &did.DIDDocument{Id: id, Controller: id}
		for i := range methods {
			id := "#key-" + strconv.Itoa(i+1)
			doc.VerificationMethod = append(doc.VerificationMethod, did.VerificationMethod{Id: id, Type: "EcdsaSecp256k1VerificationKey2019",
				Controller: doc.Id, PublicKeyHex: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}) // the generator of secp256k1, SEC 2 §2.4.1
			doc.Authentication = append(doc.Authentication, id)
		}
		return doc
	}
	for name, build := range map[string]func(*did.DIDDocument) (string, []byte, error){
		"KeyAttribute":    func(d *did.DIDDocument) (string, []byte, error) { return attribute.KeyAttribute(d, "#key-100") },
		"BundleAttribute": attribute.BundleAttribute,
	} {
		t.Run(name, func(t *testing.T) {
			allocated := func(length int) uint64 {
				doc := document(length)
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				_, _, err := build(doc)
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
