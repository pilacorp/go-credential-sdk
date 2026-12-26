package did

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// Key K, Hardhat test account #1, and key P, the public key of the W3C
// ecdsa-rdfc-2019 example, in every spelling a method can publish. The spellings
// were computed outside this package.
const (
	kHex          = "02ba5734d8f7091719471e7f7ed6b9df170dc70cc661ca05e688601ad984f068b0"
	kXY           = "ba5734d8f7091719471e7f7ed6b9df170dc70cc661ca05e688601ad984f068b0d67351e5f06073092499336ab0839ef8a521afd334e53807205fa2f08eec74f4"
	kHexUpper     = "BA5734D8F7091719471E7F7ED6B9DF170DC70CC661CA05E688601AD984F068B0D67351E5F06073092499336AB0839EF8A521AFD334E53807205FA2F08EEC74F4"
	kMultikey     = "zQ3shZxBiP5i8nVm2ZKfXTGPE4p2kZNa8bAJjKczmySvnNFrf"
	kMultikeyLong = "z7r8osCo7LfqG4L15jHEqjHzmNzqZBKDysQY4VKyYNaZi48rbeBEmmdjhwSAY1CvL7jn7RkCL276DGLpTK8nc7KmQPWJf"
	kX            = "ulc02PcJFxlHHn9-1rnfFw3HDMZhygXmiGAa2YTwaLA"
	kY            = "1nNR5fBgcwkkmTNqsIOe-KUhr9M05TgHIF-i8I7sdPQ"

	pMultikey     = w3cP256PublicMultibase
	pMultikeyLong = "z4oJ8bieLtVZKsc3F3xNBWzfjbXPfmRW826ZmoG9iCkqDPJNmHrH73eRHTPtahMJcSTPj77dG6Be4EA7fR3sKRmH775tk"
	pX            = "YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y"
	pY            = "eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk"

	// otherHex is the compressed base point of secp256k1, a key unlike K.
	otherHex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

	keysDID = "did:nda:testnet:0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
)

var (
	t1 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 = time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	t3 = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	bothPurposes = []VerificationPurpose{PurposeAuthentication, PurposeAssertionMethod}
)

func kJWK() map[string]any {
	return map[string]any{"kty": "EC", "crv": "secp256k1", "alg": "ES256K", "x": kX, "y": kY}
}

func pJWK() map[string]any {
	return map[string]any{"kty": "EC", "crv": "P-256", "alg": "ES256", "x": pX, "y": pY}
}

func hexVM(id, key string) VerificationMethod {
	return VerificationMethod{Id: keysDID + id, Type: "EcdsaSecp256k1VerificationKey2019", Controller: keysDID, PublicKeyHex: key}
}

func multikeyVM(id, key string) VerificationMethod {
	return VerificationMethod{Id: keysDID + id, Type: "Multikey", Controller: keysDID, PublicKeyMultibase: key}
}

func jsonWebKeyVM(id string, jwk map[string]any) VerificationMethod {
	return VerificationMethod{Id: keysDID + id, Type: "JsonWebKey", Controller: keysDID, PublicKeyJwk: jwk}
}

// docWith is a document that lists every vm for both purposes.
func docWith(vms ...VerificationMethod) *DIDDocument {
	doc := &DIDDocument{
		Context: []string{"https://www.w3.org/ns/did/v1", "https://w3id.org/security/v1", "https://www.w3.org/ns/cid/v1"},
		Id:      keysDID, Controller: keysDID, VerificationMethod: vms,
		DocumentMetadata: map[string]any{"type": "people"},
	}
	for _, vm := range vms {
		doc.Authentication = append(doc.Authentication, vm.Id)
		doc.AssertionMethod = append(doc.AssertionMethod, vm.Id)
	}

	return doc
}

// d0 is K as hex at #key-1, P as Multikey at #key-2 and K as JWK at #key-3.
func d0() *DIDDocument {
	return docWith(hexVM("#key-1", kHex), multikeyVM("#key-2", pMultikey), jsonWebKeyVM("#key-3", kJWK()))
}

// revoked returns vm with a revocation.
func revoked(vm VerificationMethod, reason string, at time.Time) VerificationMethod {
	vm.Revoked, vm.RevocationReason = &at, reason

	return vm
}

// wantRevoked checks the revocation of the method at fragment id.
func wantRevoked(t *testing.T, doc *DIDDocument, id, reason string, at time.Time) {
	t.Helper()

	vm := doc.FindVerificationMethod(id)
	if vm.Revoked == nil {
		t.Errorf("%s is not revoked, want %v as %q", id, at, reason)
		return
	}
	if !vm.Revoked.Equal(at) || vm.RevocationReason != reason {
		t.Errorf("%s revoked at %v as %q, want %v as %q", id, vm.Revoked, vm.RevocationReason, at, reason)
	}
}

func wantValid(t *testing.T, doc *DIDDocument, id string) {
	t.Helper()

	if vm := doc.FindVerificationMethod(id); vm.Revoked != nil || vm.RevocationReason != "" {
		t.Errorf("%s revoked at %v as %q, want valid", id, vm.Revoked, vm.RevocationReason)
	}
}

func snapshot(t *testing.T, doc *DIDDocument) string {
	t.Helper()

	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

// wantRefused runs call, which must fail and leave doc as it was, and returns
// its error.
func wantRefused(t *testing.T, doc *DIDDocument, call func() error) error {
	t.Helper()

	before := snapshot(t, doc)
	err := call()
	if err == nil {
		t.Fatal("no error, want a refusal")
	}
	if after := snapshot(t, doc); after != before {
		t.Errorf("a refused call changed the document\n was: %s\n now: %s", before, after)
	}

	return err
}

// containsKidRef reports whether refs lists the method kid of did, by fragment
// or full URL.
func containsKidRef(refs []string, kid, did string) bool {
	return slices.ContainsFunc(refs, func(ref string) bool {
		return canonicalVMID(did, ref) == canonicalVMID(did, kid)
	})
}

// An entry that names a missing method can be the only one of its list. Deleted
// as the error says, it leaves a document that Validate accepts.
func TestAddVerificationMethod_AdviceForAListNamingAMissingMethod(t *testing.T) {
	doc := &DIDDocument{
		Id:                 keysDID,
		Controller:         keysDID,
		VerificationMethod: []VerificationMethod{NewSecp256k1VM(keysDID, "#key-1", kHex)},
		Authentication:     []string{keysDID + "#key-2"},
		AssertionMethod:    []string{keysDID + "#key-1"},
	}
	newKey := NewSecp256k1VM(keysDID, "#key-2", otherHex)
	purposes := []VerificationPurpose{PurposeAssertionMethod}

	_, err := doc.AddVerificationMethod(newKey, purposes)
	if err == nil || !strings.Contains(err.Error(), "set the list to nil") {
		t.Fatalf("AddVerificationMethod: %v, want the advice to set the list to nil", err)
	}

	doc.Authentication = nil
	if _, err := doc.AddVerificationMethod(newKey, purposes); err != nil {
		t.Fatalf("AddVerificationMethod after the advice: %v", err)
	}
	if err := doc.Validate(); err != nil {
		t.Errorf("Validate: %v", err)
	}
}

// A controller that is no DID is not written, also when it comes from the document's id.
func TestAMethodControllerThatIsNoDIDIsRefused(t *testing.T) {
	for name, c := range map[string]struct{ docID, controller string }{
		"no DID":                       {keysDID, "nda"},
		"a DID URL":                    {keysDID, keysDID + "#key-1"},
		"a document id that is no DID": {"nda", ""},
	} {
		vm := VerificationMethod{Controller: c.controller, PublicKeyHex: otherHex}

		for call, publish := range map[string]func(*DIDDocument) error{
			"add": func(d *DIDDocument) error {
				_, err := d.AddVerificationMethod(vm, nil)
				return err
			},
			"rotate": func(d *DIDDocument) error {
				_, err := d.RotateVerificationMethod(d.VerificationMethod[0].Id, vm, "", t1)
				return err
			},
		} {
			doc := docWith(hexVM("#key-1", kHex))
			doc.Id = c.docID
			err := wantRefused(t, doc, func() error { return publish(doc) })
			if err == nil || !strings.Contains(err.Error(), "is not a DID (DID Core 1.0 §5.2)") {
				t.Errorf("%s, %s: %v", name, call, err)
			}
		}
	}

	doc := docWith(hexVM("#key-1", kHex))
	if _, err := doc.AddVerificationMethod(VerificationMethod{Controller: "did:other:1", PublicKeyHex: otherHex}, nil); err != nil {
		t.Errorf("a controller that is another DID: %v", err)
	}
}
