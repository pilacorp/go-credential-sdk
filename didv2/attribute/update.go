package attribute

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/vmid"
)

// reservedPrefix starts the fragments did-registrar keeps for itself: it
// refuses an update that adds a method under one.
const reservedPrefix = "revoked-"

// Update is one change to a DID document, ready to sign: the new document, its
// hash, and the attribute that writes the change to the chain.
//
// Sign one transaction per chain the DID is on, each committing to DocHash and
// carrying Name and Value, then submit them together with Document.
//
// Make it from the document as it is now, once the DID's previous update is
// confirmed. did-registrar accepts some updates made from an older document, and
// a method added in between is then lost: "vm" leaves it out, and
// AddVerificationMethod can give the new method the same #key-N.
//
// An operation makes one change, and refuses a document that is still refused by
// DIDDocument.Validate after it, also for a method the change does not touch. To
// correct such a published document, make every change in the document, with the
// methods of did.DIDDocument where there is one, then call BundleAttribute, or
// KeyAttribute when at most one method changed.
type Update struct {
	// Document is the new document. The document passed in is not modified.
	Document *did.DIDDocument
	// DocHash is Document.Hash(). A document rebuilt from the attribute can hash
	// differently: the record carries neither the order of the purpose lists nor
	// @context and metadata.
	DocHash string
	// Name is the attribute name: "key/N" when one method changed and its id is
	// #key-N, or when nothing changed and the method named in the call has such
	// an id; otherwise "vm", the records of every verification method. A name
	// over 32 bytes also gives "vm".
	Name string
	// Value is the attribute value.
	Value []byte
}

// AddVerificationMethod adds vm with the given purposes. vm.Id may be empty,
// in which case the next #key-N is assigned.
func AddVerificationMethod(doc *did.DIDDocument, vm did.VerificationMethod, purposes []did.VerificationPurpose) (*Update, error) {
	return change(doc, func(next *did.DIDDocument) (string, error) {
		return next.AddVerificationMethod(vm, purposes)
	})
}

// RevokeVerificationMethod marks the key of kid revoked at revokedAt (now when
// zero) for reason, in every method that holds it
// (did.DIDDocument.RevokeVerificationMethod). The attribute carries the
// revocation, so chain and document agree. Verifiers of go-credential-sdk refuse
// the key from that time on, except those that chose to accept reason.
// keyCompromise and an empty reason cannot be chosen that way; only a rule the
// verifier writes itself (vc.WithAcceptKey) accepts them.
//
// Revoking the method does not stop a leaked DID key from sending updates under
// a capability it already has. The issuer must revoke each of those capIds, or
// call bumpCapabilityEpoch, which ends every capability that issuer has signed
// for that registry, used or not, including a CAP_CREATE signature not yet sent.
func RevokeVerificationMethod(doc *did.DIDDocument, kid, reason string, revokedAt time.Time) (*Update, error) {
	return change(doc, func(next *did.DIDDocument) (string, error) {
		return kid, next.RevokeVerificationMethod(kid, reason, revokedAt)
	})
}

// AddVerificationMethodPurposes grants kid the given purposes.
func AddVerificationMethodPurposes(doc *did.DIDDocument, kid string, purposes []did.VerificationPurpose) (*Update, error) {
	return change(doc, func(next *did.DIDDocument) (string, error) {
		return kid, next.AddVerificationMethodPurposes(kid, purposes)
	})
}

// RemoveVerificationMethodPurposes takes the given purposes away from kid.
// Taking the last method out of a purpose is refused, as in
// did.DIDDocument.RemoveVerificationMethodPurposes: give the purpose to another
// method in an update before this one, or make both changes in the document and
// publish it with BundleAttribute.
func RemoveVerificationMethodPurposes(doc *did.DIDDocument, kid string, purposes []did.VerificationPurpose) (*Update, error) {
	return change(doc, func(next *did.DIDDocument) (string, error) {
		return kid, next.RemoveVerificationMethodPurposes(kid, purposes)
	})
}

// RotateVerificationMethod adds newVM with oldKid's purposes and revokes the
// key of oldKid. At least two methods change, so the attribute is the "vm"
// bundle. From revokedAt on, what the old key signed verifies only for verifiers
// that accept the reason, superseded by default
// (did.DIDDocument.RotateVerificationMethod).
func RotateVerificationMethod(
	doc *did.DIDDocument, oldKid string, newVM did.VerificationMethod, reason string, revokedAt time.Time,
) (*Update, error) {
	return change(doc, func(next *did.DIDDocument) (string, error) {
		return next.RotateVerificationMethod(oldKid, newVM, reason, revokedAt)
	})
}

// change applies op to a copy of doc and publishes what changed. op returns the
// id of the method it was asked to change.
func change(doc *did.DIDDocument, op func(next *did.DIDDocument) (string, error)) (*Update, error) {
	next, err := clone(doc)
	if err != nil {
		return nil, err
	}

	// Read before op, which edits the copy in place.
	before := recordsByID(next)

	kid, err := op(next)
	if err != nil {
		return nil, err
	}

	changed := changedMethods(before, next)
	for _, vm := range changed {
		if frag, _ := fragment(vm.Id); before[vmid.Absolute(next.Id, vm.Id)] == nil &&
			strings.HasPrefix(strings.ToLower(frag), reservedPrefix) {
			return nil, fmt.Errorf("verification method id %s: did-registrar keeps the ids #%s… for itself",
				errtext.Quote(vm.Id), reservedPrefix)
		}
	}

	name, value, err := attributeOf(next, kid, changed)
	if err != nil {
		return nil, err
	}

	writeRevocationsInUTC(next, name)

	docHash, err := next.Hash()
	if err != nil {
		return nil, err
	}

	return &Update{Document: next, DocHash: docHash, Name: name, Value: value}, nil
}

// writeRevocationsInUTC gives each method of doc that the attribute name writes
// its revocation time in UTC, so document and record state it in the same text. A
// method the attribute does not write keeps its text: no record would carry the
// new one. The pointer is new, because an added method can share the caller's.
func writeRevocationsInUTC(doc *did.DIDDocument, name string) {
	for i := range doc.VerificationMethod {
		vm := &doc.VerificationMethod[i]
		if vm.Revoked == nil {
			continue
		}

		if own, _ := NameFor(vm.Id); name == VMBundleAttributeName || name == own {
			at := vm.Revoked.UTC()
			vm.Revoked = &at
		}
	}
}

// attributeOf is the attribute that writes the changed methods of doc: key/N
// for one method that has such a name, else the bundle. When nothing changed it
// is the attribute of kid.
func attributeOf(doc *did.DIDDocument, kid string, changed []*did.VerificationMethod) (string, []byte, error) {
	if len(changed) > 1 {
		return BundleAttribute(doc)
	}

	if len(changed) == 1 {
		kid = changed[0].Id
	}

	if _, err := NameFor(kid); err != nil {
		return BundleAttribute(doc)
	}

	return KeyAttribute(doc, kid)
}

// recordsByID is the record of each method of doc, by absolute id.
func recordsByID(doc *did.DIDDocument) map[string]*Record {
	purposes := indexPurposes(doc)
	records := make(map[string]*Record, len(doc.VerificationMethod))

	for i := range doc.VerificationMethod {
		vm := &doc.VerificationMethod[i]
		records[vmid.Absolute(doc.Id, vm.Id)] = purposes.record(vm)
	}

	return records
}

// changedMethods is the methods of after that before does not have, or has with
// another record. No operation removes a method.
func changedMethods(before map[string]*Record, after *did.DIDDocument) []*did.VerificationMethod {
	purposes := indexPurposes(after)

	var changed []*did.VerificationMethod
	for i := range after.VerificationMethod {
		vm := &after.VerificationMethod[i]

		old := before[vmid.Absolute(after.Id, vm.Id)]
		if old == nil || !sameRecord(old, purposes.record(vm)) {
			changed = append(changed, vm)
		}
	}

	return changed
}

// sameRecord reports whether two records of purposeIndex.record say the same.
// That function lists purposes in one order.
func sameRecord(a, b *Record) bool {
	if a.PublicKey != b.PublicKey || a.KeyType != b.KeyType || !slices.Equal(a.Purposes, b.Purposes) {
		return false
	}

	if a.Revoked == nil || b.Revoked == nil {
		return a.Revoked == b.Revoked
	}

	return a.Revoked.Time.Equal(b.Revoked.Time) && a.Revoked.Reason == b.Revoked.Reason
}

// clone copies doc through its JSON form, so the copy cannot share a slice or a
// map with the original. It refuses a revocation time that the JSON form would
// move, which no later check could see.
func clone(doc *did.DIDDocument) (*did.DIDDocument, error) {
	if doc == nil {
		return nil, errors.New("document is nil")
	}

	for i := range doc.VerificationMethod {
		if err := checkRevocationOffset(&doc.VerificationMethod[i]); err != nil {
			return nil, err
		}
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("copy document: %s", errtext.Quote(err.Error()))
	}

	var next did.DIDDocument
	if err := json.Unmarshal(raw, &next); err != nil {
		return nil, fmt.Errorf("copy document: %s", errtext.Quote(err.Error()))
	}

	return &next, nil
}
