package attribute

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/vmid"
)

const (
	keyPrefix = "key/"
	kidPrefix = "key-"

	// maxNameLength is the length of the contract's bytes32 name.
	maxNameLength = 32
)

// KeyAttribute is the key/N attribute that publishes one verification method of
// the document. It refuses a document that DIDDocument.Validate refuses, a
// method of another DID, two methods with one id, a revocation time the record
// cannot state, and a method whose id is not #key-N, which only the "vm" bundle
// can carry. did-registrar also compares the update with the published document
// and with the other methods: a key revoked under one id and valid under another
// passes here and is refused there.
//
// The record gives a revoked time in UTC. A caller that edits a document itself
// puts the revoked time of each method written here in UTC before Hash, so both
// state it in the same text; an Update already does.
func KeyAttribute(doc *did.DIDDocument, kid string) (string, []byte, error) {
	if err := checkDocument(doc); err != nil {
		return "", nil, err
	}

	vm := doc.FindVerificationMethod(kid)
	if vm == nil {
		return "", nil, fmt.Errorf("verification method %s not found", errtext.Quote(kid))
	}

	if _, err := publishedFragment(doc, vm); err != nil {
		return "", nil, err
	}

	name, err := NameFor(vm.Id)
	if err != nil {
		return "", nil, err
	}

	value, err := indexPurposes(doc).record(vm).Encode()
	if err != nil {
		return "", nil, fmt.Errorf("verification method %s: %w", errtext.Quote(vm.Id), err)
	}

	return name, value, nil
}

// BundleAttribute is the "vm" attribute that publishes every verification
// method of the document. It refuses what KeyAttribute refuses, except for the
// #key-N form of an id, and like it leaves the comparison with the published
// document to did-registrar.
//
// The attribute replaces the whole list of methods, and did-registrar accepts one
// made from an older document: a method added in between is lost. Read the
// document right before the change.
//
// The record gives a revoked time in UTC. A caller that edits a document itself
// puts the revoked time of each method written here in UTC before Hash, so both
// state it in the same text; an Update already does.
func BundleAttribute(doc *did.DIDDocument) (string, []byte, error) {
	if err := checkDocument(doc); err != nil {
		return "", nil, err
	}

	if len(doc.VerificationMethod) == 0 {
		return "", nil, errors.New("document declares no verification method")
	}

	// One index for the whole bundle: reading both purpose lists per method was
	// quadratic, 730 ms for a 12000-method document.
	purposes := indexPurposes(doc)
	records := make([]VMRecord, 0, len(doc.VerificationMethod))

	for i := range doc.VerificationMethod {
		vm := &doc.VerificationMethod[i]

		frag, err := publishedFragment(doc, vm)
		if err != nil {
			return "", nil, err
		}

		records = append(records, VMRecord{ID: "#" + frag, Record: *purposes.record(vm)})
	}

	value, err := EncodeVMBundle(records)
	if err != nil {
		return "", nil, err
	}

	return VMBundleAttributeName, value, nil
}

// checkDocument holds a whole document, whichever methods the attribute writes, to
// DIDDocument.Validate and to what did-registrar refuses in one: a method of
// another DID, two methods with one id, and a revocation time that it or the
// document's JSON cannot state. It compares ids without case, as did-registrar
// does.
func checkDocument(doc *did.DIDDocument) error {
	if err := doc.Validate(); err != nil {
		// Validate can refuse a method the call does not touch, and an operation
		// makes one change only.
		return fmt.Errorf("%w; to correct a verification method or a purpose list of a published document, make every change it needs, then publish it with BundleAttribute, or with KeyAttribute when at most one method changed", err)
	}

	prefix := strings.ToLower(doc.Id) + "#"
	seen := make(map[string]struct{}, len(doc.VerificationMethod))

	for i := range doc.VerificationMethod {
		vm := &doc.VerificationMethod[i]

		id := strings.ToLower(vmid.Absolute(doc.Id, vm.Id))
		if !strings.HasPrefix(id, prefix) {
			return fmt.Errorf("verification method %s does not belong to %s",
				errtext.Quote(vm.Id), errtext.Quote(doc.Id))
		}

		if _, dup := seen[id]; dup {
			return fmt.Errorf("verification method %s repeats an earlier id, in another case or form",
				errtext.Quote(vm.Id))
		}

		seen[id] = struct{}{}

		if vm.Revoked != nil {
			if err := checkRevocationTime(*vm.Revoked); err != nil {
				return fmt.Errorf("verification method %s: %w", errtext.Quote(vm.Id), err)
			}

			if err := checkRevocationOffset(vm); err != nil {
				return err
			}
		}
	}

	return nil
}

// checkRevocationOffset refuses a revocation time whose zone offset has seconds.
// The document's JSON cuts such an offset to the minute (RFC 3339 §5.6) and so
// states another instant than the document and its record.
func checkRevocationOffset(vm *did.VerificationMethod) error {
	if vm.Revoked == nil {
		return nil
	}

	if _, offset := vm.Revoked.Zone(); offset%60 != 0 {
		return fmt.Errorf("verification method %s: the revocation time has a zone offset with seconds; give it in UTC",
			errtext.Quote(vm.Id))
	}

	return nil
}

// publishedFragment is the fragment a record names vm by. It refuses a method
// that a reader could not rebuild from its record, which carries neither the
// DID, nor a controller, nor a reason without a time.
func publishedFragment(doc *did.DIDDocument, vm *did.VerificationMethod) (string, error) {
	frag, ok := fragment(vm.Id)
	if !ok || (vm.Id != "#"+frag && vm.Id != doc.Id+"#"+frag) {
		return "", fmt.Errorf("verification method id %s is not #<fragment> or %s#<fragment>",
			errtext.Quote(vm.Id), errtext.Quote(doc.Id))
	}

	if vm.Controller != doc.Id {
		return "", fmt.Errorf("verification method %s: controller %s is not the DID %s",
			errtext.Quote(vm.Id), errtext.Quote(vm.Controller), errtext.Quote(doc.Id))
	}

	if vm.RevocationReason != "" && vm.Revoked == nil {
		return "", fmt.Errorf("verification method %s has a revocationReason and no revoked time",
			errtext.Quote(vm.Id))
	}

	return frag, nil
}

// fragment is the text after the "#" of a verification method id. It is false
// for an id without exactly one "#" (RFC 3986 §3.5) or with nothing after it.
func fragment(id string) (string, bool) {
	_, frag, found := strings.Cut(id, "#")

	return frag, found && frag != "" && !strings.Contains(frag, "#")
}

// NameFor maps a verification method id ("did:nda:0x…#key-3", "#key-3" or
// "key-3") to its attribute name, "key/3". A name longer than the contract's 32
// bytes is an error.
func NameFor(kid string) (string, error) {
	frag, ok := fragment(kid)
	if !ok && !strings.Contains(kid, "#") {
		frag, ok = kid, true
	}

	digits, isKey := strings.CutPrefix(frag, kidPrefix)
	if !ok || !isKey {
		return "", fmt.Errorf("verification method id %s is not #key-N", errtext.Quote(kid))
	}

	// did-registrar completes the attribute's index back into "#key-" + index,
	// digit for digit, so "#key-01" published as key/1 names #key-1 there.
	if digits == "" || digits[0] == '0' || strings.Trim(digits, "0123456789") != "" {
		return "", fmt.Errorf("verification method id %s: the N in #key-N must be a positive number with no leading zero",
			errtext.Quote(kid))
	}

	name := keyPrefix + digits
	if len(name) > maxNameLength {
		return "", nameTooLong(name)
	}

	return name, nil
}

// NameToBytes32 is an attribute name in the contract's bytes32 form, right
// padded with zeros.
func NameToBytes32(name string) ([32]byte, error) {
	var b [maxNameLength]byte
	if len(name) > len(b) {
		return b, nameTooLong(name)
	}

	copy(b[:], name)

	return b, nil
}

func nameTooLong(name string) error {
	return fmt.Errorf("attribute name %s exceeds %d bytes", errtext.Quote(name), maxNameLength)
}

// JWKRecordKey is the "k" of a JsonWebKey record: the JWK as JSON in RFC 7638
// member order (crv, kty, x, y). An empty JWK gives "", which Validate refuses.
func JWKRecordKey(jwk map[string]any) string {
	if len(jwk) == 0 {
		return ""
	}

	b, err := json.Marshal(map[string]any{
		"crv": jwk["crv"],
		"kty": jwk["kty"],
		"x":   jwk["x"],
		"y":   jwk["y"],
	})
	if err != nil {
		return ""
	}

	return string(b)
}

// purposeIndex holds which methods a document lists under assertionMethod and
// authentication, by absolute id, so "#key-1" and "did:…#key-1" are one method.
type purposeIndex struct {
	did          string
	assert, auth map[string]struct{}
}

func indexPurposes(doc *did.DIDDocument) purposeIndex {
	byID := func(refs []string) map[string]struct{} {
		set := make(map[string]struct{}, len(refs))
		for _, ref := range refs {
			set[vmid.Absolute(doc.Id, ref)] = struct{}{}
		}

		return set
	}

	return purposeIndex{did: doc.Id, assert: byID(doc.AssertionMethod), auth: byID(doc.Authentication)}
}

// of reads the purpose codes the document grants one method, assert first.
func (p purposeIndex) of(kid string) []string {
	id := vmid.Absolute(p.did, kid)

	var purposes []string
	if _, ok := p.assert[id]; ok {
		purposes = append(purposes, PurposeAssert)
	}

	if _, ok := p.auth[id]; ok {
		purposes = append(purposes, PurposeAuth)
	}

	return purposes
}

// record is the record of one of the document's verification methods.
func (p purposeIndex) record(vm *did.VerificationMethod) *Record {
	rec := &Record{
		PublicKey: vm.PublicKeyHex,
		Purposes:  p.of(vm.Id),
	}

	switch vm.Type {
	case KeyTypeMultikey:
		rec.PublicKey = vm.PublicKeyMultibase
		rec.KeyType = KeyTypeMultikey
	case KeyTypeJsonWebKey:
		rec.PublicKey = JWKRecordKey(vm.PublicKeyJwk)
		rec.KeyType = KeyTypeJsonWebKey
	}

	if vm.Revoked != nil {
		rec.Revoked = &RevokedRecord{Time: *vm.Revoked, Reason: vm.RevocationReason}
	}

	return rec
}
