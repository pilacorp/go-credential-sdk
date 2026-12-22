package attribute_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pilacorp/go-credential-sdk/didv2"
	"github.com/pilacorp/go-credential-sdk/didv2/attribute"
	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

// platformDocument is what the platform creates: secp256k1 #key-1 for both
// purposes, P-256 Multikey #key-2 for assertion.
func platformDocument(t *testing.T) *did.DIDDocument {
	t.Helper()

	kp, err := did.GenerateECDSAKeyPair()
	if err != nil {
		t.Fatalf("key: %v", err)
	}

	issuerSigner, err := signer.NewDefaultProvider(kp.GetPrivateKeyHex())
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	g, err := didv2.NewDIDGenerator(didv2.WithIssuerSignerProvider(issuerSigner))
	if err != nil {
		t.Fatalf("generator: %v", err)
	}

	res, err := g.GenerateDID(t.Context(), did.DIDTypePeople, "", nil, didv2.WithP256VerificationMethod())
	if err != nil {
		t.Fatalf("GenerateDID: %v", err)
	}

	return res.Document
}

func freshSecpKey(t *testing.T) string {
	t.Helper()

	kp, err := did.GenerateECDSAKeyPair()
	if err != nil {
		t.Fatalf("key: %v", err)
	}

	return kp.GetPublicKeyHex()
}

// requireUpdate checks what every update owes did-registrar: the hash is the new
// document's, and the document passed in is left as it was.
func requireUpdate(t *testing.T, before string, doc *did.DIDDocument, u *attribute.Update) {
	t.Helper()

	got, err := u.Document.Hash()
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if got != u.DocHash {
		t.Errorf("DocHash %s, the document hashes to %s", u.DocHash, got)
	}

	after, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(after) != before {
		t.Error("the input document was modified")
	}
}

func snapshot(t *testing.T, doc *did.DIDDocument) string {
	t.Helper()

	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	return string(raw)
}

func record(t *testing.T, u *attribute.Update) *attribute.Record {
	t.Helper()

	rec, err := attribute.DecodeRecord(u.Value)
	if err != nil {
		t.Fatalf("decode %s: %v", u.Value, err)
	}

	return rec
}

func TestAddingAMethodPublishesItsKeyN(t *testing.T) {
	doc := platformDocument(t)
	before := snapshot(t, doc)
	key := freshSecpKey(t)

	u, err := attribute.AddVerificationMethod(doc, did.VerificationMethod{PublicKeyHex: key},
		[]did.VerificationPurpose{did.PurposeAuthentication})
	if err != nil {
		t.Fatalf("AddVerificationMethod: %v", err)
	}

	requireUpdate(t, before, doc, u)

	if u.Name != "key/3" || len(u.Document.VerificationMethod) != 3 {
		t.Fatalf("name %s, %d methods", u.Name, len(u.Document.VerificationMethod))
	}

	rec := record(t, u)
	if rec.PublicKey != key || !slices.Equal(rec.Purposes, []string{attribute.PurposeAuth}) || rec.KeyType != "" || rec.Revoked != nil {
		t.Errorf("record %+v", rec)
	}
}

// did-registrar refuses a revocation whose record has no revoked block: the key
// would stay valid on chain while the document says it is revoked.
func TestRevokingAMethodPublishesTheRevocation(t *testing.T) {
	doc := platformDocument(t)
	before := snapshot(t, doc)
	// Written at +07:00; the record carries the same instant in UTC.
	at := time.Date(2026, 11, 27, 7, 0, 0, 0, time.FixedZone("+07", 7*3600))

	u, err := attribute.RevokeVerificationMethod(doc, "#key-2", "keyCompromise", at)
	if err != nil {
		t.Fatalf("RevokeVerificationMethod: %v", err)
	}

	requireUpdate(t, before, doc, u)

	if u.Name != "key/2" {
		t.Fatalf("name %s", u.Name)
	}

	if !strings.Contains(string(u.Value), `"kt":"Multikey","revoked":{"t":"2026-11-27T00:00:00Z","reason":"keyCompromise"}`) {
		t.Errorf("value %s", u.Value)
	}

	if vm := u.Document.FindVerificationMethod("#key-2"); vm == nil || vm.Revoked == nil {
		t.Error("#key-2 is not revoked in the new document")
	}
}

// The document states the revocation time in UTC, as the record does.
func TestRevokeAndRotateWriteUTCInTheDocument(t *testing.T) {
	doc := platformDocument(t)
	at := time.Date(2026, 11, 27, 7, 0, 0, 0, time.FixedZone("+07", 7*3600))

	revoke, err := attribute.RevokeVerificationMethod(doc, "#key-2", "keyCompromise", at)
	if err != nil {
		t.Fatalf("RevokeVerificationMethod: %v", err)
	}

	vm := revoke.Document.FindVerificationMethod("#key-2")
	if vm == nil || vm.Revoked == nil {
		t.Fatal("#key-2 is not revoked")
	}
	if loc := vm.Revoked.Location(); loc != time.UTC {
		t.Errorf("revoked time location = %v, want UTC", loc)
	}
	if !vm.Revoked.Equal(at) {
		t.Errorf("revoked time instant changed: %v vs %v", vm.Revoked, at)
	}

	rotate, err := attribute.RotateVerificationMethod(doc, "#key-1",
		did.VerificationMethod{PublicKeyHex: freshSecpKey(t)}, "superseded", at)
	if err != nil {
		t.Fatalf("RotateVerificationMethod: %v", err)
	}

	vm = rotate.Document.FindVerificationMethod("#key-1")
	if vm == nil || vm.Revoked == nil {
		t.Fatal("#key-1 is not revoked after rotation")
	}
	if loc := vm.Revoked.Location(); loc != time.UTC {
		t.Errorf("rotated key revoked time location = %v, want UTC", loc)
	}
}

func TestChangingPurposesPublishesTheMethodsNewPurposes(t *testing.T) {
	doc := platformDocument(t)
	before := snapshot(t, doc)

	added, err := attribute.AddVerificationMethodPurposes(doc, "#key-2", []did.VerificationPurpose{did.PurposeAuthentication})
	if err != nil {
		t.Fatalf("AddVerificationMethodPurposes: %v", err)
	}

	requireUpdate(t, before, doc, added)

	if rec := record(t, added); added.Name != "key/2" || !slices.Equal(rec.Purposes, []string{attribute.PurposeAssert, attribute.PurposeAuth}) {
		t.Errorf("%s %+v", added.Name, rec)
	}

	removed, err := attribute.RemoveVerificationMethodPurposes(doc, "#key-1", []did.VerificationPurpose{did.PurposeAuthentication})
	if err != nil {
		t.Fatalf("RemoveVerificationMethodPurposes: %v", err)
	}

	requireUpdate(t, before, doc, removed)

	if rec := record(t, removed); removed.Name != "key/1" || !slices.Equal(rec.Purposes, []string{attribute.PurposeAssert}) {
		t.Errorf("%s %+v", removed.Name, rec)
	}

	// Every purpose of #key-2 removed: the record lists none as [], not null.
	emptied, err := attribute.RemoveVerificationMethodPurposes(doc, "#key-2",
		[]did.VerificationPurpose{did.PurposeAssertionMethod, did.PurposeAuthentication})
	if err != nil {
		t.Fatalf("RemoveVerificationMethodPurposes #key-2: %v", err)
	}

	requireUpdate(t, before, doc, emptied)

	if !strings.Contains(string(emptied.Value), `"p":[]`) {
		t.Errorf("key/2 with no purpose: %s", emptied.Value)
	}
}

// A rotation changes two methods, the new one and the revoked one; a key/N
// would write only one, so the attribute is the bundle, and it names every
// method of the new document.
func TestRotatingAMethodPublishesTheWholeSet(t *testing.T) {
	doc := platformDocument(t)
	before := snapshot(t, doc)

	u, err := attribute.RotateVerificationMethod(doc, "#key-1",
		did.VerificationMethod{PublicKeyHex: freshSecpKey(t)}, "superseded", time.Time{})
	if err != nil {
		t.Fatalf("RotateVerificationMethod: %v", err)
	}

	requireUpdate(t, before, doc, u)

	if u.Name != attribute.VMBundleAttributeName {
		t.Fatalf("name %s", u.Name)
	}

	records, err := attribute.DecodeVMBundle(u.Value)
	if err != nil {
		t.Fatalf("DecodeVMBundle: %v", err)
	}

	if len(records) != len(u.Document.VerificationMethod) || len(records) != 3 {
		t.Fatalf("%d records for %d methods", len(records), len(u.Document.VerificationMethod))
	}

	if records[0].ID != "#key-1" || records[0].Revoked == nil || records[2].ID != "#key-3" || records[2].Revoked != nil {
		t.Errorf("bundle %s", u.Value)
	}
}

// A failed operation leaves nothing behind: the input is untouched and no
// update is returned to sign.
func TestAFailedOperationReturnsNoUpdate(t *testing.T) {
	doc := platformDocument(t)
	before := snapshot(t, doc)

	if u, err := attribute.RevokeVerificationMethod(doc, "#key-9", "keyCompromise", time.Time{}); err == nil || u != nil {
		t.Fatalf("revoked a method the document does not have: %v", u)
	}

	if snapshot(t, doc) != before {
		t.Error("the input document was modified")
	}

	// CID 1.0 §2.3.1: a published authentication lists one or more methods.
	doc.Authentication = doc.Authentication[:1]
	before = snapshot(t, doc)

	u, err := attribute.RemoveVerificationMethodPurposes(doc, "#key-1", []did.VerificationPurpose{did.PurposeAuthentication})
	if err == nil || !strings.Contains(err.Error(), "would list no verification method") || u != nil {
		t.Fatalf("removed the last method of authentication: %v, %v", u, err)
	}

	if snapshot(t, doc) != before {
		t.Error("the input document was modified")
	}
}

// CID 1.0 §2.3.1 and §2.3.2: a purpose list has one or more methods. A published
// document with an empty one is updated once the list is nil or has a method.
func TestADocumentWithAnEmptyPurposeListIsRepairedFirst(t *testing.T) {
	const wantErr = "authentication lists no verification method"

	auth := []did.VerificationPurpose{did.PurposeAuthentication}
	newKey := func() did.VerificationMethod {
		return did.NewSecp256k1VM(fixedDID, "#key-3", freshSecpKey(t))
	}
	grant := func(doc *did.DIDDocument, kid string, purposes ...did.VerificationPurpose) *did.DIDDocument {
		t.Helper()

		before := snapshot(t, doc)
		u, err := attribute.AddVerificationMethodPurposes(doc, kid, purposes)
		if err != nil {
			t.Fatalf("grant %v to %s: %v", purposes, kid, err)
		}
		requireUpdate(t, before, doc, u)

		return u.Document
	}

	doc := fixedDocument()
	doc.Authentication = []string{}

	if u, err := attribute.RevokeVerificationMethod(doc, "#key-1", "keyCompromise", time.Time{}); u != nil || err == nil || !strings.Contains(err.Error(), wantErr) {
		t.Errorf("revoke before the grant: %v, %v", u, err)
	}

	if u, err := attribute.RotateVerificationMethod(doc, "#key-1", newKey(), "superseded", time.Time{}); u != nil || err == nil || !strings.Contains(err.Error(), wantErr) {
		t.Errorf("rotate before the grant: %v, %v", u, err)
	}

	if _, err := attribute.RevokeVerificationMethod(grant(doc, "#key-2", auth...), "#key-1", "keyCompromise", time.Time{}); err != nil {
		t.Errorf("revoke after the grant: %v", err)
	}

	u, err := attribute.RotateVerificationMethod(grant(doc, "#key-1", auth...), "#key-1", newKey(), "superseded", time.Time{})
	if err != nil {
		t.Fatalf("rotate after the grant: %v", err)
	}

	if !slices.Contains(u.Document.Authentication, fixedDID+"#key-3") {
		t.Errorf("authentication %v lacks the new key", u.Document.Authentication)
	}

	if _, err := attribute.AddVerificationMethod(doc, newKey(), auth); err != nil {
		t.Errorf("add a method with the purpose: %v", err)
	}

	without := fixedDocument()
	without.Authentication = nil
	u, err = attribute.RevokeVerificationMethod(without, "#key-1", "keyCompromise", time.Time{})
	if err != nil {
		t.Fatalf("revoke with the list set to nil: %v", err)
	}

	if u.Document.Authentication != nil {
		t.Errorf("authentication %v, want none", u.Document.Authentication)
	}

	doc.AssertionMethod = []string{}
	grant(doc, "#key-2", did.PurposeAuthentication, did.PurposeAssertionMethod)

	// The only method can still be revoked: both changes in one update.
	only := fixedDocument()
	only.VerificationMethod = only.VerificationMethod[:1]
	only.Authentication, only.AssertionMethod = []string{}, only.AssertionMethod[:1]

	if err := only.AddVerificationMethodPurposes("#key-1", auth); err != nil {
		t.Fatal(err)
	}

	if err := only.RevokeVerificationMethod("#key-1", "keyCompromise", time.Time{}); err != nil {
		t.Fatal(err)
	}

	if _, _, err := attribute.BundleAttribute(only); err != nil {
		t.Errorf("BundleAttribute: %v", err)
	}
}

// The attribute follows from what changed, not from the operation. #key-4 is the
// key of #key-1 in another form, so revoking one revokes both.
func TestTheAttributeWritesEveryMethodThatChanged(t *testing.T) {
	at := time.Date(2026, 12, 8, 7, 0, 0, 0, time.FixedZone("", 7*3600))
	twoForms := func() *did.DIDDocument {
		return withMethod(fixedDocument(), did.VerificationMethod{Id: fixedDID + "#key-4", PublicKeyHex: secpKeyUncompressed})
	}
	third := func(fragment string) *did.DIDDocument {
		return withMethod(fixedDocument(), did.VerificationMethod{Id: fixedDID + "#" + fragment, PublicKeyHex: secpKey2})
	}
	revoke := func(kid, reason string) func(*did.DIDDocument) (*attribute.Update, error) {
		return func(doc *did.DIDDocument) (*attribute.Update, error) {
			return attribute.RevokeVerificationMethod(doc, kid, reason, at)
		}
	}
	grant := func(kid string) func(*did.DIDDocument) (*attribute.Update, error) {
		return func(doc *did.DIDDocument) (*attribute.Update, error) {
			return attribute.AddVerificationMethodPurposes(doc, kid, []did.VerificationPurpose{did.PurposeAuthentication})
		}
	}

	const (
		both    = `"p":["assert","auth"]`
		key1    = `"k":"` + secpKey + `",` + both
		key2    = `"k":"` + p256Key + `",` + both + `,"kt":"Multikey"`
		key4    = `"k":"` + secpKeyUncompressed + `",` + both
		method3 = `"k":"` + secpKey2 + `",` + both
		soft    = `,"revoked":{"t":"2026-12-08T00:00:00Z","reason":"superseded"}`
		hard    = `,"revoked":{"t":"2026-12-08T00:00:00Z","reason":"keyCompromise"}`
	)

	halfRevoked := func() *did.DIDDocument {
		doc, utc := twoForms(), at.UTC()
		doc.VerificationMethod[0].Revoked, doc.VerificationMethod[0].RevocationReason = &utc, "superseded"

		return doc
	}
	bundle3 := func(fragment, revocation string) string {
		return `[{"id":"#key-1",` + key1 + `},{"id":"#key-2",` + key2 + `},{"id":"#` + fragment + `",` + method3 + revocation + `}]`
	}
	ones := strings.Repeat("1", 28)

	for name, c := range map[string]struct {
		doc         *did.DIDDocument
		op          func(*did.DIDDocument) (*attribute.Update, error)
		name, value string
	}{
		"add": {fixedDocument(), func(doc *did.DIDDocument) (*attribute.Update, error) {
			return attribute.AddVerificationMethod(doc, did.VerificationMethod{PublicKeyHex: secpKey2},
				[]did.VerificationPurpose{did.PurposeAuthentication})
		}, "key/3", `{"k":"` + secpKey2 + `","p":["auth"]}`},
		"revoke": {fixedDocument(), revoke("#key-2", "keyCompromise"), "key/2", `{` + key2 + hard + `}`},
		"remove a purpose": {fixedDocument(), func(doc *did.DIDDocument) (*attribute.Update, error) {
			return attribute.RemoveVerificationMethodPurposes(doc, "#key-2", []did.VerificationPurpose{did.PurposeAuthentication})
		}, "key/2", `{"k":"` + p256Key + `","p":["assert"],"kt":"Multikey"}`},
		"rotate": {fixedDocument(), func(doc *did.DIDDocument) (*attribute.Update, error) {
			return attribute.RotateVerificationMethod(doc, "#key-1", did.VerificationMethod{PublicKeyHex: secpKey2}, "superseded", at)
		}, "vm", `[{"id":"#key-1",` + key1 + soft + `},{"id":"#key-2",` + key2 + `},{"id":"#key-3",` + method3 + `}]`},
		"revoke a key in two forms": {twoForms(), revoke("#key-1", "superseded"), "vm",
			`[{"id":"#key-1",` + key1 + soft + `},{"id":"#key-2",` + key2 + `},{"id":"#key-4",` + key4 + soft + `}]`},
		"revoke the form left": {halfRevoked(), revoke("#key-1", "superseded"), "key/4", `{` + key4 + soft + `}`},
		"raise both forms": {halfRevoked(), revoke("#key-1", "keyCompromise"), "vm",
			`[{"id":"#key-1",` + key1 + hard + `},{"id":"#key-2",` + key2 + `},{"id":"#key-4",` + key4 + hard + `}]`},
		"revoke an id that is not #key-N": {third("auth"), revoke("#auth", "superseded"), "vm", bundle3("auth", soft)},
		"revoke #key-01":                  {third("key-01"), revoke("#key-01", "superseded"), "vm", bundle3("key-01", soft)},
		"revoke 28 digits":                {third("key-" + ones), revoke("#key-"+ones, "superseded"), "key/" + ones, `{` + method3 + soft + `}`},
		"revoke 29 digits":                {third("key-1" + ones), revoke("#key-1"+ones, "superseded"), "vm", bundle3("key-1"+ones, soft)},
		"grant what is granted":           {fixedDocument(), grant("#key-2"), "key/2", `{` + key2 + `}`},
		"grant #auth what it has":         {third("auth"), grant("#auth"), "vm", bundle3("auth", "")},
		"raise a carried id": {withRevoked(third("revoked-1"), 2, "superseded", at.UTC()), revoke("#revoked-1", "keyCompromise"),
			"vm", bundle3("revoked-1", hard)},
	} {
		before := snapshot(t, c.doc)

		u, err := c.op(c.doc)
		if err != nil {
			t.Errorf("%s: %v", name, err)

			continue
		}

		requireUpdate(t, before, c.doc, u)

		if u.Name != c.name || string(u.Value) != c.value {
			t.Errorf("%s:\n got %s %s\nwant %s %s", name, u.Name, u.Value, c.name, c.value)
		}

		if strings.HasPrefix(name, "grant") {
			if hash, err := c.doc.Hash(); err != nil || u.DocHash != hash {
				t.Errorf("%s: hash %s, was %s, %v", name, u.DocHash, hash, err)
			}
		}
	}
}

// The document has the revocation time in UTC as its record does, for a method
// the operation adds as well as one it revokes, and does not share the caller's.
func TestAnAddedRevocationIsWrittenInUTC(t *testing.T) {
	at := time.Date(2026, 12, 8, 7, 6, 30, 0, time.FixedZone("", 7*3600+6*60+30))

	u, err := attribute.AddVerificationMethod(fixedDocument(),
		did.VerificationMethod{PublicKeyHex: secpKey2, Revoked: &at, RevocationReason: "superseded"}, nil)
	if err != nil {
		t.Fatal(err)
	}

	got := u.Document.FindVerificationMethod("#key-3").Revoked
	if got == &at || got.Location() != time.UTC || !got.Equal(at) {
		t.Errorf("revoked %v", got)
	}

	if want := `{"k":"` + secpKey2 + `","p":[],"revoked":{"t":"2026-12-08T00:00:00Z","reason":"superseded"}}`; string(u.Value) != want {
		t.Errorf("value %s", u.Value)
	}
}

// The record gives a revocation in UTC, so the document has it in the same text
// for every method the attribute writes. A method the attribute does not write
// keeps its text.
func TestDocumentAndRecordStateARevocationInOneText(t *testing.T) {
	const (
		held = `"revoked":"2026-01-02T07:00:00+07:00"`
		utc  = `"revoked":"2026-01-02T00:00:00Z"`
	)

	at := time.Date(2026, 1, 2, 7, 0, 0, 0, time.FixedZone("", 7*3600))

	document := func() *did.DIDDocument { return withRevoked(fixedDocument(), 1, "superseded", at) }

	for name, c := range map[string]struct {
		op        func(doc *did.DIDDocument) (*attribute.Update, error)
		held, utc int
	}{
		"vm": {func(doc *did.DIDDocument) (*attribute.Update, error) {
			return attribute.RotateVerificationMethod(doc, "#key-1",
				did.VerificationMethod{PublicKeyHex: secpKey2}, "superseded", at)
		}, 0, 2},
		// #key-2 does not have the purpose, so nothing changes but its text.
		"key/2": {func(doc *did.DIDDocument) (*attribute.Update, error) {
			doc.Authentication = doc.Authentication[:1]

			return attribute.RemoveVerificationMethodPurposes(doc, "#key-2",
				[]did.VerificationPurpose{did.PurposeAuthentication})
		}, 0, 1},
		"key/1": {func(doc *did.DIDDocument) (*attribute.Update, error) {
			return attribute.RevokeVerificationMethod(doc, "#key-1", "superseded", at)
		}, 1, 1},
	} {
		u, err := c.op(document())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		raw, err := json.Marshal(u.Document)
		if err != nil {
			t.Fatal(err)
		}

		if u.Name != name || strings.Count(string(raw), held) != c.held || strings.Count(string(raw), utc) != c.utc {
			t.Errorf("%s: attribute %s, document %s", name, u.Name, raw)
		}

		if got := strings.Count(string(u.Value), `"t":"2026-01-02T00:00:00Z"`); got != c.utc {
			t.Errorf("%s: value %s", name, u.Value)
		}
	}
}

// RFC 3339 §5.6 has no seconds in a zone offset, so the copy an operation works
// on would hold another instant than the document it was given.
func TestOperationsRefuseAHeldTimeTheCopyWouldMove(t *testing.T) {
	at := time.Date(2026, 12, 8, 7, 6, 30, 0, time.FixedZone("", 7*3600+6*60+30))
	auth := []did.VerificationPurpose{did.PurposeAuthentication}

	for name, op := range map[string]func(doc *did.DIDDocument) (*attribute.Update, error){
		"add": func(doc *did.DIDDocument) (*attribute.Update, error) {
			return attribute.AddVerificationMethod(doc, did.VerificationMethod{PublicKeyHex: secpKey2}, nil)
		},
		"revoke": func(doc *did.DIDDocument) (*attribute.Update, error) {
			return attribute.RevokeVerificationMethod(doc, "#key-1", "superseded", time.Time{})
		},
		"add purposes": func(doc *did.DIDDocument) (*attribute.Update, error) {
			return attribute.AddVerificationMethodPurposes(doc, "#key-1", auth)
		},
		"remove purposes": func(doc *did.DIDDocument) (*attribute.Update, error) {
			return attribute.RemoveVerificationMethodPurposes(doc, "#key-1", auth)
		},
		"rotate": func(doc *did.DIDDocument) (*attribute.Update, error) {
			return attribute.RotateVerificationMethod(doc, "#key-1",
				did.VerificationMethod{PublicKeyHex: secpKey2}, "superseded", time.Time{})
		},
	} {
		u, err := op(withRevoked(fixedDocument(), 1, "superseded", at))
		if err == nil || !strings.Contains(err.Error(), "#key-2") || !strings.Contains(err.Error(), "offset with seconds") {
			t.Errorf("%s: %+v, %v", name, u, err)
		}
	}

	// An offset in whole minutes can be written.
	minutes := time.Date(2026, 12, 8, 5, 30, 0, 0, time.FixedZone("", 5*3600+30*60))
	if _, err := attribute.RevokeVerificationMethod(withRevoked(fixedDocument(), 1, "superseded", minutes),
		"#key-1", "superseded", time.Time{}); err != nil {
		t.Errorf("an offset of +05:30: %v", err)
	}
}

// did-registrar refuses a document that drops a revoked key, so a DID that
// published a private key has to be able to revoke it and be updated again.
func TestADIDThatPublishedAPrivateKeyCanGoOn(t *testing.T) {
	doc := fixedDocument()
	doc.VerificationMethod = append(doc.VerificationMethod, did.VerificationMethod{
		Id: fixedDID + "#key-3", Type: attribute.KeyTypeSecp256k1, Controller: fixedDID,
		PublicKeyHex: strings.Repeat("5a", 32),
	})

	if _, err := attribute.RevokeVerificationMethod(doc, "#key-1", "superseded", time.Time{}); err == nil {
		t.Error("updated while the private key is live")
	}

	u, err := attribute.RevokeVerificationMethod(doc, "#key-3", "keyCompromise", time.Time{})
	if err != nil || u.Name != "key/3" {
		t.Fatalf("revoke: %+v, %v", u, err)
	}

	next, err := attribute.AddVerificationMethod(u.Document, did.VerificationMethod{PublicKeyHex: secpKey2}, nil)
	if err != nil || next.Name != "key/4" {
		t.Errorf("the update after it: %+v, %v", next, err)
	}
}

func TestOperationsRefuseATimeOutOfRange(t *testing.T) {
	beyond := time.Date(9999, 12, 31, 23, 59, 59, 0, time.FixedZone("", -10*3600))

	if _, err := attribute.RevokeVerificationMethod(fixedDocument(), "#key-2", "superseded", beyond); err == nil {
		t.Error("revoked after year 9999")
	}

	if _, err := attribute.AddVerificationMethod(fixedDocument(),
		did.VerificationMethod{PublicKeyHex: secpKey2, Revoked: &beyond}, nil); err == nil {
		t.Error("added a method revoked after year 9999")
	}

	// Go's zero time means now.
	start := time.Now()
	zero := time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)

	u, err := attribute.RevokeVerificationMethod(fixedDocument(), "#key-2", "superseded", zero)
	if err != nil {
		t.Fatal(err)
	}

	if got := u.Document.FindVerificationMethod("#key-2").Revoked; got.Before(start.Add(-time.Second)) || got.After(time.Now()) {
		t.Errorf("revoked %v", got)
	}
}

// did-registrar keeps the #revoked- ids for keys it carries over itself.
func TestOperationsRefuseANewReservedID(t *testing.T) {
	for _, fragment := range []string{"revoked-1", "Revoked-x"} {
		vm := did.VerificationMethod{Id: "#" + fragment, PublicKeyHex: secpKey2}

		if _, err := attribute.AddVerificationMethod(fixedDocument(), vm, nil); err == nil {
			t.Errorf("added #%s", fragment)
		}

		if _, err := attribute.RotateVerificationMethod(fixedDocument(), "#key-1", vm, "superseded", time.Time{}); err == nil {
			t.Errorf("rotated to #%s", fragment)
		}
	}
}

// did-registrar refuses kt "JsonWebKey" until did-registrar#348 is deployed.
// The check lives in Encode and EncodeVMBundle, so every path that produces
// a value hits it; KeyAttribute and BundleAttribute reach it through Encode.
func TestAJsonWebKeyMethodIsNotPublishedYet(t *testing.T) {
	doc := platformDocument(t)

	vm, err := did.NewSecp256k1JsonWebKeyVM(doc.Id, "#key-3", freshSecpKey(t))
	if err != nil {
		t.Fatal(err)
	}
	doc.VerificationMethod = append(doc.VerificationMethod, vm)

	if _, _, err := attribute.KeyAttribute(doc, "#key-3"); !errors.Is(err, attribute.ErrJsonWebKeyNotAccepted) {
		t.Errorf("KeyAttribute: got %v, want ErrJsonWebKeyNotAccepted", err)
	}

	if _, _, err := attribute.BundleAttribute(doc); !errors.Is(err, attribute.ErrJsonWebKeyNotAccepted) {
		t.Errorf("BundleAttribute: got %v, want ErrJsonWebKeyNotAccepted", err)
	}

	// Encode and EncodeVMBundle refuse it directly, not only through the
	// higher-level helpers.
	rec := &attribute.Record{PublicKey: `{"crv":"P-256","kty":"EC","x":"x","y":"y"}`, Purposes: []string{"auth"}, KeyType: attribute.KeyTypeJsonWebKey}
	if _, err := rec.Encode(); !errors.Is(err, attribute.ErrJsonWebKeyNotAccepted) {
		t.Errorf("Record.Encode: got %v, want ErrJsonWebKeyNotAccepted", err)
	}

	bundle := []attribute.VMRecord{{ID: "#key-3", Record: *rec}}
	if _, err := attribute.EncodeVMBundle(bundle); !errors.Is(err, attribute.ErrJsonWebKeyNotAccepted) {
		t.Errorf("EncodeVMBundle: got %v, want ErrJsonWebKeyNotAccepted", err)
	}

	// The other methods of the same document still publish.
	if _, _, err := attribute.KeyAttribute(doc, "#key-1"); err != nil {
		t.Errorf("KeyAttribute #key-1: %v", err)
	}
}
