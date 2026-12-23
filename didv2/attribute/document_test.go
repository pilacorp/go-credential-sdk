package attribute_test

import (
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/didv2/attribute"
	"github.com/pilacorp/go-credential-sdk/didv2/did"
)

const (
	fixedDID = "did:nda:0x1111111111111111111111111111111111111111"

	// The base points of secp256k1 (SEC 2 v2.0 §2.4.1) in both forms, twice it, and
	// the base point of P-256 (SEC 2 v2.0 §2.4.2) as a Multikey.
	secpKey             = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	secpKeyUncompressed = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" +
		"483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
	secpKey2 = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
	p256Key  = "zDnaepsL7AXenJkVYdkh5KuKsSU7Ykh7kyXaLLU7auN9FWSiZ"

	// A P-256 key written uncompressed, which CID 1.0 §2.2.2 does not allow.
	p256KeyUncompressed = "z4oJ8bieLtVZKsc3F3xNBWzfjbXPfmRW826ZmoG9iCkqDPJNmHrH73eRHTPtahMJcSTPj77dG6Be4EA7fR3sKRmH775tk"
)

// fixedDocument has #key-1 in hex and #key-2 as a Multikey, both with both
// purposes.
func fixedDocument() *did.DIDDocument {
	doc := &did.DIDDocument{
		Context:    []string{"https://www.w3.org/ns/did/v1", "https://www.w3.org/ns/cid/v1"},
		Id:         fixedDID,
		Controller: fixedDID,
	}
	withMethod(doc, did.VerificationMethod{Id: fixedDID + "#key-1", PublicKeyHex: secpKey})

	return withMethod(doc, did.VerificationMethod{Id: fixedDID + "#key-2", PublicKeyMultibase: p256Key})
}

// withMethod adds vm with both purposes to doc and returns doc. It writes the
// document itself, so a test can build one the SDK's operations refuse.
func withMethod(doc *did.DIDDocument, vm did.VerificationMethod) *did.DIDDocument {
	vm.Controller = fixedDID
	vm.Type = attribute.KeyTypeSecp256k1
	if vm.PublicKeyMultibase != "" {
		vm.Type = attribute.KeyTypeMultikey
	}

	doc.VerificationMethod = append(doc.VerificationMethod, vm)
	doc.Authentication = append(doc.Authentication, vm.Id)
	doc.AssertionMethod = append(doc.AssertionMethod, vm.Id)

	return doc
}

func withRevoked(doc *did.DIDDocument, i int, reason string, at time.Time) *did.DIDDocument {
	doc.VerificationMethod[i].Revoked, doc.VerificationMethod[i].RevocationReason = &at, reason

	return doc
}

// rename gives method i another id, and its references with it.
func rename(doc *did.DIDDocument, i int, id string) {
	old := doc.VerificationMethod[i].Id
	doc.VerificationMethod[i].Id = id

	for _, refs := range [][]string{doc.Authentication, doc.AssertionMethod} {
		for j := range refs {
			if refs[j] == old {
				refs[j] = id
			}
		}
	}
}

// A method that is published has to be the one a reader rebuilds from its
// record: this DID's, controlled by it, under one fragment.
func TestAMethodAReaderCannotRebuildIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		id, controller, reason string
		says                   string
		added                  bool // AddVerificationMethod keeps the defect
	}{
		"two fragments":              {fixedDID + "#x#key-2", fixedDID, "", "#x#key-2", true},
		"no fragment":                {fixedDID + "#", fixedDID, "", "#", true},
		"the DID in another case":    {strings.ToUpper(fixedDID) + "#key-2", fixedDID, "", "DID:NDA", true},
		"another controller":         {fixedDID + "#key-2", "did:nda:0xother", "", "did:nda:0xother", true},
		"no controller":              {fixedDID + "#key-2", "", "", "controller", false},
		"a reason and no revocation": {fixedDID + "#key-2", fixedDID, "superseded", "revocationReason", true},
	} {
		doc := fixedDocument()
		rename(doc, 1, c.id)
		doc.VerificationMethod[1].Controller = c.controller
		doc.VerificationMethod[1].RevocationReason = c.reason

		_, _, bundleErr := attribute.BundleAttribute(doc)
		_, _, keyErr := attribute.KeyAttribute(doc, c.id)
		errs := map[string]error{"BundleAttribute": bundleErr, "KeyAttribute": keyErr}

		if c.added {
			vm := did.VerificationMethod{
				Id: strings.Replace(c.id, "key-2", "key-5", 1), Controller: c.controller,
				RevocationReason: c.reason, PublicKeyHex: secpKey2,
			}
			_, errs["AddVerificationMethod"] = attribute.AddVerificationMethod(fixedDocument(), vm, nil)
		}

		for call, err := range errs {
			if err == nil || !strings.Contains(err.Error(), strings.Replace(c.says, "key-2", "key-", 1)) {
				t.Errorf("%s, %s: %v", name, call, err)
			}
		}
	}
}

// DIDDocument.Validate lets a revoked method keep an id that is no DID URL, so
// only this package keeps two fragments out of a record.
func TestARevokedMethodWithTwoFragmentsIsRefused(t *testing.T) {
	doc := fixedDocument()
	rename(doc, 1, fixedDID+"#x#key-2")
	withRevoked(doc, 1, "superseded", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))

	if err := doc.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	if _, _, err := attribute.BundleAttribute(doc); err == nil || !strings.Contains(err.Error(), "is not #<fragment>") {
		t.Error(err)
	}
}

// What only a published method is held to does not stop the holder of an odd
// document from revoking another key. What DIDDocument.Validate or did-registrar
// refuses in a whole document does.
func TestTheRestOfTheDocument(t *testing.T) {
	year0 := time.Date(0, 6, 1, 0, 0, 0, 0, time.UTC)

	for name, c := range map[string]struct {
		edit    func(*did.DIDDocument)
		refused bool
	}{
		"another controller":       {func(d *did.DIDDocument) { d.VerificationMethod[0].Controller = "did:nda:0xother" }, false},
		"no controller":            {func(d *did.DIDDocument) { d.VerificationMethod[0].Controller = "" }, true},
		"a padded key":             {func(d *did.DIDDocument) { d.VerificationMethod[0].PublicKeyHex += " " }, false},
		"a method of another DID":  {func(d *did.DIDDocument) { rename(d, 0, "did:nda:0xother#key-1") }, true},
		"a method of a longer DID": {func(d *did.DIDDocument) { rename(d, 0, fixedDID+"1#key-1") }, true},
		"revoked in year 0000":     {func(d *did.DIDDocument) { withRevoked(d, 0, "superseded", year0) }, true},
		"an id in two cases": {func(d *did.DIDDocument) {
			withMethod(d, did.VerificationMethod{Id: fixedDID + "#KEY-1", PublicKeyHex: secpKey2})
		}, true},
		"an id in two forms": {func(d *did.DIDDocument) {
			d.VerificationMethod = append(d.VerificationMethod, d.VerificationMethod[0])
			d.VerificationMethod[2].Id, d.VerificationMethod[2].PublicKeyHex = "#key-1", secpKey2
		}, true},
		"a type that is not the key's": {func(d *did.DIDDocument) { d.VerificationMethod[0].Type = "JsonWebKey2020" }, true},
		"an uncompressed Multikey": {func(d *did.DIDDocument) {
			d.VerificationMethod[0].PublicKeyHex, d.VerificationMethod[0].PublicKeyMultibase = "", p256KeyUncompressed
			d.VerificationMethod[0].Type = attribute.KeyTypeMultikey
		}, true},
		"an id with a space":   {func(d *did.DIDDocument) { rename(d, 0, fixedDID+"#key 1") }, true},
		"an unknown reference": {func(d *did.DIDDocument) { d.Authentication[0] = "did:other#key-2" }, true},
	} {
		doc := fixedDocument()
		c.edit(doc)

		u, err := attribute.RevokeVerificationMethod(doc, "#key-2", "superseded", time.Time{})
		if (err != nil) != c.refused || (err == nil && u.Name != "key/2") {
			t.Errorf("%s: revoke gave %+v, %v", name, u, err)
		}

		if _, _, err := attribute.KeyAttribute(doc, "#key-2"); (err != nil) != c.refused {
			t.Errorf("%s: KeyAttribute %v", name, err)
		}

		if _, _, err := attribute.BundleAttribute(doc); c.refused && err == nil {
			t.Errorf("%s: BundleAttribute accepted it", name)
		}
	}

	if _, _, err := attribute.BundleAttribute(nil); err == nil {
		t.Error("BundleAttribute accepted no document")
	}

	if _, _, err := attribute.KeyAttribute(nil, "#key-1"); err == nil {
		t.Error("KeyAttribute accepted no document")
	}

	if _, _, err := attribute.BundleAttribute(&did.DIDDocument{Id: fixedDID}); err == nil {
		t.Error("BundleAttribute accepted a document with no method")
	}
}

// Two methods Validate refuses: revoking either alone is refused for the other,
// so the error has to name the way that takes both changes at once.
func TestTwoRefusedMethodsAreRevokedInOneBundle(t *testing.T) {
	doc := fixedDocument()
	withMethod(doc, did.VerificationMethod{Id: fixedDID + "#key-3", PublicKeyHex: strings.Repeat("5a", 32)})
	withMethod(doc, did.VerificationMethod{Id: fixedDID + "#key-4", PublicKeyHex: strings.Repeat("6b", 32)})

	for kid, other := range map[string]string{"#key-3": "#key-4", "#key-4": "#key-3"} {
		_, err := attribute.RevokeVerificationMethod(doc, kid, "keyCompromise", time.Time{})
		if err == nil || !strings.Contains(err.Error(), other) || !strings.Contains(err.Error(), "BundleAttribute") {
			t.Errorf("revoke %s: %v", kid, err)
		}
	}

	for _, kid := range []string{"#key-3", "#key-4"} {
		if err := doc.RevokeVerificationMethod(kid, "keyCompromise", time.Time{}); err != nil {
			t.Fatal(err)
		}
	}

	_, value, err := attribute.BundleAttribute(doc)
	if err != nil {
		t.Fatal(err)
	}

	if n := strings.Count(string(value), `"reason":"keyCompromise"`); n != 2 {
		t.Errorf("%d revocations in %s, want 2", n, value)
	}
}

// "#key-2" and "did:…#key-2" are one id, in a reference and in a method. A
// method with a relative id has no purpose: DIDDocument.Validate finds no
// reference to it.
func TestRelativeAndAbsoluteIDsAreOne(t *testing.T) {
	doc := fixedDocument()
	doc.VerificationMethod = append(doc.VerificationMethod, did.VerificationMethod{
		Id: "#key-3", Type: attribute.KeyTypeSecp256k1, Controller: fixedDID, PublicKeyHex: secpKey2,
	})
	doc.Authentication = []string{"#key-1", "#key-2"}
	doc.AssertionMethod = []string{"#key-1", "#key-2"}

	u, err := attribute.RevokeVerificationMethod(doc, "#key-2", "superseded", time.Time{})
	if err != nil {
		t.Fatal(err)
	}

	// Only #key-2 changed, and it keeps both purposes.
	if u.Name != "key/2" || len(record(t, u).Purposes) != 2 {
		t.Errorf("%s %s", u.Name, u.Value)
	}
}

// did-registrar compares the DID of a method without case, so a DID written with
// upper-case hex is published.
func TestADIDWithUpperCaseHexIsPublished(t *testing.T) {
	doc := fixedDocument()
	doc.Id = "did:nda:0xABCDEF1111111111111111111111111111111111"
	doc.Controller = doc.Id

	for i, fragment := range []string{"#key-1", "#key-2"} {
		rename(doc, i, doc.Id+fragment)
		doc.VerificationMethod[i].Controller = doc.Id
	}

	if name, _, err := attribute.KeyAttribute(doc, "#key-2"); err != nil || name != "key/2" {
		t.Errorf("KeyAttribute gave %s, %v", name, err)
	}

	if _, _, err := attribute.BundleAttribute(doc); err != nil {
		t.Errorf("BundleAttribute: %v", err)
	}
}

// A purpose belongs to the method the reference names, not to every method with
// the same last fragment.
func TestPurposesAreReadByTheWholeID(t *testing.T) {
	revoked := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	doc := fixedDocument()
	doc.VerificationMethod = append(doc.VerificationMethod, did.VerificationMethod{
		Id: fixedDID + "#x#key-2", Type: attribute.KeyTypeSecp256k1, Controller: fixedDID, PublicKeyHex: secpKey2,
		Revoked: &revoked, RevocationReason: "superseded",
	})
	doc.Authentication = []string{fixedDID + "#x#key-2"}

	u, err := attribute.RevokeVerificationMethod(doc, "#key-2", "superseded", time.Time{})
	if err != nil {
		t.Fatal(err)
	}

	if rec := record(t, u); u.Name != "key/2" || len(rec.Purposes) != 1 || rec.Purposes[0] != attribute.PurposeAssert {
		t.Errorf("%s %+v", u.Name, rec)
	}

	// did.DIDDocument.Validate refuses such an id in a method that is not revoked.
	doc.VerificationMethod[2].Revoked, doc.VerificationMethod[2].RevocationReason = nil, ""
	if _, err := attribute.RevokeVerificationMethod(doc, "#key-2", "superseded", time.Time{}); err == nil ||
		!strings.Contains(err.Error(), "#x#key-2") {
		t.Errorf("a live method under two fragments: %v", err)
	}

	// A method id written as "#auth".
	doc = fixedDocument()
	doc.VerificationMethod = append(doc.VerificationMethod, did.VerificationMethod{
		Id: "#auth", Type: attribute.KeyTypeSecp256k1, Controller: fixedDID, PublicKeyHex: secpKey2,
	})

	u, err = attribute.RevokeVerificationMethod(doc, "#auth", "superseded", time.Time{})
	if err != nil || u.Name != attribute.VMBundleAttributeName {
		t.Fatalf("revoke #auth: %+v, %v", u, err)
	}
}

// A published method without a controller stops the update of every key, revoked or
// not, until it is filled in; the correction and the change go in one vm.
func TestAMethodWithoutControllerIsCorrectedWithTheBundle(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		doc := fixedDocument()
		if revoked {
			withRevoked(doc, 0, "superseded", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
		}
		doc.VerificationMethod[0].Controller = ""

		_, err := attribute.RevokeVerificationMethod(doc, "#key-2", "keyCompromise", time.Time{})
		if err == nil || !strings.Contains(err.Error(), "set it to the document's id") || !strings.Contains(err.Error(), "BundleAttribute") {
			t.Errorf("revoked %v, before the correction: %v", revoked, err)
		}

		doc.VerificationMethod[0].Controller = doc.Id
		if err := doc.RevokeVerificationMethod("#key-2", "keyCompromise", time.Time{}); err != nil {
			t.Fatal(err)
		}
		if name, _, err := attribute.BundleAttribute(doc); err != nil || name != attribute.VMBundleAttributeName {
			t.Errorf("revoked %v, after the correction: %s, %v", revoked, name, err)
		}
	}
}

// BundleAttribute refuses a method that has another DID as its controller, so beside
// one a correction goes out with KeyAttribute.
func TestACorrectionBesideAForeignControllerUsesKeyAttribute(t *testing.T) {
	for name, c := range map[string]struct{ damage, correct func(*did.DIDDocument) }{
		"a method without controller": {
			func(d *did.DIDDocument) { d.VerificationMethod[1].Controller = "" },
			func(d *did.DIDDocument) { d.VerificationMethod[1].Controller = d.Id },
		},
		"an empty purpose list": {
			func(d *did.DIDDocument) { d.Authentication = []string{} },
			func(d *did.DIDDocument) { d.Authentication = nil },
		},
	} {
		doc := fixedDocument()
		doc.VerificationMethod[0].Controller = "did:other:1"
		c.damage(doc)

		if _, _, err := attribute.KeyAttribute(doc, "#key-2"); err == nil || !strings.Contains(err.Error(), "KeyAttribute when at most one method changed") {
			t.Errorf("%s, before the correction: %v", name, err)
		}

		c.correct(doc)
		if _, _, err := attribute.BundleAttribute(doc); err == nil || !strings.Contains(err.Error(), `controller "did:other:1"`) {
			t.Errorf("%s, BundleAttribute: %v", name, err)
		}
		if key, _, err := attribute.KeyAttribute(doc, "#key-2"); err != nil || key != "key/2" {
			t.Errorf("%s, KeyAttribute: %s, %v", name, key, err)
		}
	}
}

func TestADocumentItsOwnJSONCannotStateIsRefused(t *testing.T) {
	noID := fixedDocument()
	noID.Id = ""
	rename(noID, 0, "#key-1")
	rename(noID, 1, "#key-2")

	for i := range noID.VerificationMethod {
		noID.VerificationMethod[i].Controller = ""
	}

	// Another method's time stops the attribute of #key-1 too.
	seconds := withRevoked(fixedDocument(), 1, "superseded",
		time.Date(2026, 12, 8, 7, 6, 30, 0, time.FixedZone("", 7*3600+6*60+30)))

	attr := func(_ string, _ []byte, err error) error { return err }
	_, revokeErr := attribute.RevokeVerificationMethod(noID, "#key-2", "superseded", time.Time{})

	for name, c := range map[string]struct {
		err  error
		says string
	}{
		"no id, KeyAttribute":      {attr(attribute.KeyAttribute(noID, "#key-1")), `id "" is not a DID`},
		"no id, BundleAttribute":   {attr(attribute.BundleAttribute(noID)), `id "" is not a DID`},
		"no id, revoke":            {revokeErr, `id "" is not a DID`},
		"seconds, KeyAttribute":    {attr(attribute.KeyAttribute(seconds, "#key-1")), "zone offset with seconds"},
		"seconds, BundleAttribute": {attr(attribute.BundleAttribute(seconds)), "zone offset with seconds"},
	} {
		if c.err == nil || !strings.Contains(c.err.Error(), c.says) {
			t.Errorf("%s: %v", name, c.err)
		}
	}
}

func TestNameForMapsAMethodIDToItsAttribute(t *testing.T) {
	for kid, want := range map[string]string{
		"did:nda:testnet:0xab#key-3": "key/3",
		"#key-12":                    "key/12",
		"key-1":                      "key/1",
		// The longest N the contract's 32 bytes hold.
		"#key-" + strings.Repeat("1", 28): "key/" + strings.Repeat("1", 28),
	} {
		if got, err := attribute.NameFor(kid); err != nil || got != want {
			t.Errorf("NameFor(%q) = %q, %v; want %q", kid, got, err, want)
		}
	}

	// "#key-01" as key/1 would name #key-1 to did-registrar, which completes
	// the index digit for digit.
	for _, kid := range []string{"#key-0", "#key-x", "#owner", "#1", "", "#key-01", "#key-", "#key-1a", "#key-+1", "#key-١",
		"did:nda:0xab#x#key-1", "#" + "#key-1", "#key-" + strings.Repeat("1", 29)} {
		if _, err := attribute.NameFor(kid); err == nil {
			t.Errorf("NameFor(%q) accepted", kid)
		}
	}

	// The error says what the caller should do, not just "has no key index":
	// #key-01 and #key-0 both have something after #key-, but neither is a
	// positive number with no leading zero.
	for _, kid := range []string{"#key-0", "#key-01"} {
		_, err := attribute.NameFor(kid)
		if err == nil || !strings.Contains(err.Error(), "positive number with no leading zero") {
			t.Errorf("NameFor(%q): want error mentioning positive number with no leading zero, got %v", kid, err)
		}
	}
}
