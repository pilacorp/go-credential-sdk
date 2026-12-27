package did

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
)

// ErrAlreadyRevoked is wrapped by RevokeVerificationMethod when every method
// that holds the key already has the revocation the call would give it, and by
// RotateVerificationMethod when any method that holds the key is revoked.
var ErrAlreadyRevoked = errors.New("verification method is already revoked")

// reasonKeyCompromise is the revocation reason of a key that leaked or may
// have (RFC 5280 §5.3.1). The verifiers of go-credential-sdk refuse every
// signature by such a key from its revoked time on, not before it.
const reasonKeyCompromise = "keyCompromise"

// VerificationPurpose is a DID relationship purpose supported by Pila.
type VerificationPurpose string

const (
	PurposeAuthentication  VerificationPurpose = "authentication"
	PurposeAssertionMethod VerificationPurpose = "assertionMethod"
)

var supportedPurposes = []VerificationPurpose{
	PurposeAuthentication,
	PurposeAssertionMethod,
}

// FindVerificationMethod returns the VM with the given full id (e.g.
// "did:nda:0x...#key-2") or fragment ("#key-2"). Returns nil if not found.
func (doc *DIDDocument) FindVerificationMethod(idOrFragment string) *VerificationMethod {
	if i := doc.indexOfMethod(idOrFragment); i >= 0 {
		return &doc.VerificationMethod[i]
	}

	return nil
}

// indexOfMethod is FindVerificationMethod by index; -1 is not found.
func (doc *DIDDocument) indexOfMethod(idOrFragment string) int {
	if doc == nil {
		return -1
	}

	target := canonicalVMID(doc.Id, idOrFragment)

	return slices.IndexFunc(doc.VerificationMethod, func(vm VerificationMethod) bool {
		return canonicalVMID(doc.Id, vm.Id) == target
	})
}

// AddVerificationMethod appends a new VM and grants it the listed purposes.
// If vm.Id is empty, it assigns the next sequential "did...#key-N" id; a
// fragment id ("#key-3") is canonicalised to the full URL form.
//
// An empty vm.Controller becomes the document's id. It must be a DID (DID Core 1.0
// §5.2), of this document or another.
//
// The VM must publish exactly one key material field: PublicKeyHex
// (secp256k1), PublicKeyMultibase (P-256 Multikey) or PublicKeyJwk
// (JsonWebKey). An empty Type is defaulted from that field; a Type that
// contradicts it is rejected.
//
// A key may be published once in each form, such as publicKeyHex and
// publicKeyJwk, and its forms share one state. So a key is refused when a
// method already holds it in the same form, whatever the spelling, when any
// method that holds it is revoked, and when vm itself carries a revocation that
// the methods already holding the key do not.
//
// authentication or assertionMethod can name an id no method has. Adding a
// method under that id would grant it the purpose, so the call is refused unless
// purposes lists it.
//
// What a document publishes stays public, so key text that looks private is
// refused, revoked or not: a publicKeyMultibase must have the header, length and
// form of a public key of CID 1.0 §2.2.2 or of a compressed secp256k1 key, and a
// publicKeyHex must not have the size of a private key, 57 to 64 hex digits after
// leading zeros, whatever other characters it holds; it is not checked to be a
// public key. The id must hold only what a DID URL can (DID Core 1.0 §3.2), with
// one "#" at most; it is not checked to start with a DID.
//
// A revoked time in vm is written in UTC with the fraction of a second dropped.
//
// A document that has no @context gets the one of a new document, here and in the
// other operations on its methods and purposes. When the document declares an
// @context, an operation appends the context that defines what it writes, when it is
// missing: https://www.w3.org/ns/cid/v1 for a Multikey or JsonWebKey,
// https://w3id.org/security/v1 for revoked on a publicKeyHex method. A publicKeyHex
// method without revoked appends nothing: neither context defines its type or
// publicKeyHex. RevokeVerificationMethod and RotateVerificationMethod append
// https://www.w3.org/ns/cid/v1 for every type of method, also to an @context they
// just filled in. The entries the document declares keep their order and bytes. A
// term that one of them defines, and an appended context defines differently, can take
// the meaning of the appended one; when the entry protects that term, a JSON-LD
// processor can refuse the document (JSON-LD 1.1 §4.1.11).
//
// Returns the assigned VM id.
func (doc *DIDDocument) AddVerificationMethod(vm VerificationMethod, purposes []VerificationPurpose) (string, error) {
	if doc == nil {
		return "", fmt.Errorf("document is nil")
	}
	if doc.Id == "" {
		return "", fmt.Errorf("document.id is required")
	}

	expectedType, err := vmTypeFor(vm)
	if err != nil {
		return "", err
	}
	// Validate purposes before touching the document: a later failure must
	// not leave a half-added VM behind.
	if err := validatePurposes(purposes); err != nil {
		return "", err
	}

	if vm.Id == "" {
		vm.Id = doc.nextSequentialKid()
	}
	vm.Id = canonicalVMID(doc.Id, vm.Id)
	if err := checkMethodID(vm.Id); err != nil {
		return "", err
	}

	if vm.Type == "" {
		vm.Type = expectedType
	}
	if vm.Type != expectedType {
		return "", fmt.Errorf("verification method type %s does not match its key material: expected %s", errtext.Quote(vm.Type), expectedType)
	}

	if vm.Controller == "" {
		vm.Controller = doc.Id
	}
	if err := checkDID(vm.Controller); err != nil {
		return "", fmt.Errorf("verification method controller %w (DID Core 1.0 §5.2)", err)
	}

	if doc.FindVerificationMethod(vm.Id) != nil {
		return "", fmt.Errorf("verification method already exists: %s", errtext.Quote(vm.Id))
	}
	for _, p := range doc.purposesListing(map[string]struct{}{vm.Id: {}}) {
		if !slices.Contains(purposes, p) {
			return "", fmt.Errorf("%s already names %s, which no verification method has: ask for that purpose too, or delete the entry from the document's %s list, and set the list to nil when that was its only entry",
				p, errtext.Quote(vm.Id), p)
		}
	}
	if err := doc.checkNewKey(vm); err != nil {
		return "", err
	}
	// After checkNewKey, so that a key already held is reported with its holder.
	if err := checkPublished(vm); err != nil {
		return "", fmt.Errorf("verification method %s: %w", errtext.Quote(vm.Id), err)
	}

	// Clip: a copy of the document can share the list.
	doc.VerificationMethod = append(slices.Clip(doc.VerificationMethod), ownMethod(vm))
	doc.ensureContext(methodContext(&vm))

	for _, p := range purposes {
		if err := doc.addPurpose(p, vm.Id); err != nil {
			return "", err
		}
	}

	return vm.Id, nil
}

// checkNewKey refuses a vm whose key the document already holds, unless vm
// publishes a valid key in a form it does not have yet.
func (doc *DIDDocument) checkNewKey(vm VerificationMethod) error {
	held := doc.methodsHolding(keyOf(vm))
	for _, i := range held {
		existing := doc.VerificationMethod[i]
		if formOf(existing) == formOf(vm) {
			return fmt.Errorf("verification method with the same public key already exists: %s", errtext.Quote(existing.Id))
		}
		if existing.Revoked != nil {
			return fmt.Errorf("the public key is revoked: verification method %s holds it", errtext.Quote(existing.Id))
		}
	}
	if len(held) > 0 && (vm.Revoked != nil || vm.RevocationReason != "") {
		return fmt.Errorf("verification method %s holds the same public key and is not revoked: add this form without a revocation, then revoke the key",
			errtext.Quote(doc.VerificationMethod[held[0]].Id))
	}

	return nil
}

// RotateVerificationMethod replaces the key of oldKid with newVM: it appends
// newVM with every purpose a method holding the old key has, and revokes every
// one of those methods.
//
// From revokedAt on, what the old key signed verifies only for verifiers that
// accept the reason, superseded by default (vc.WithAcceptRevokedKeys,
// didresolver.AcceptRevokedKeys), and for them for good, since the call
// writes no expires. Every other verifier refuses it: issue those credentials and
// status lists again, as new documents signed with the new key, since a proof
// added to an old JSON-LD one leaves the old proof there. A revokedAt ahead of
// now leaves time for that. The SDK no longer picks the old key to sign with; a
// token built before the change can still be signed, so build it again.
//
// newVM goes through AddVerificationMethod, which validates its key material,
// type and id. The purposes asked for are those of the old key, so a new id that
// another purpose list already names is refused; delete that entry from the list
// first, and set the list to nil when that was its only entry.
//
// A zero revokedAt is the current time and an empty reason is "superseded". The
// time is written in UTC with the fraction of a second dropped. The call wraps
// ErrAlreadyRevoked when any method that holds the old key is revoked, and
// refuses a newVM that holds the old key in any form.
//
// Only newVM is published. When the old key also had a JsonWebKey method, add
// the one of the new key with AddVerificationMethod.
//
// Returns the new VM id.
func (doc *DIDDocument) RotateVerificationMethod(oldKid string, newVM VerificationMethod, reason string, revokedAt time.Time) (string, error) {
	if doc == nil {
		return "", fmt.Errorf("document is nil")
	}
	if oldKid == "" {
		return "", fmt.Errorf("old_kid is required")
	}
	if reason == "" {
		reason = "superseded"
	}

	old := doc.indexOfMethod(oldKid)
	if old < 0 {
		return "", fmt.Errorf("verification method not found: %s", errtext.Quote(oldKid))
	}
	held := doc.formsOf(old)
	for _, i := range held {
		if vm := doc.VerificationMethod[i]; vm.Revoked != nil {
			return "", fmt.Errorf("%w: %s", ErrAlreadyRevoked, errtext.Quote(vm.Id))
		}
	}
	if slices.Contains(doc.methodsHolding(keyOf(newVM)), old) {
		return "", fmt.Errorf("the new verification method holds the public key of %s, the one to replace", errtext.Quote(oldKid))
	}

	newID, err := doc.AddVerificationMethod(newVM, doc.purposesOf(held))
	if err != nil {
		return "", err
	}
	doc.setRevocation(held, revocation{revokedTime(revokedAt), reason})

	return newID, nil
}

// RevokeVerificationMethod revokes the key of kid: every method that holds the
// key, in any form, gets the same revoked time and reason. Revoking a
// JsonWebKey method therefore revokes the publicKeyHex method of the same key;
// to retire one form only, remove its purposes with
// RemoveVerificationMethodPurposes, once another method is listed for each.
// More than one method can change, so the update sent to the chain must carry
// each of them, with the time and reason read from the document.
//
// Keys on two curves are two keys even when they share a private key, as
// #key-1 and #key-2 of GenerateDID do. When that private key leaks, revoke
// both.
//
// A private key that a document published stays public. Revoke the method that
// shows it and also every method that holds its public key, all with the reason
// keyCompromise: they are different keys to this package, so one call does not
// cover them, and another reason is one a verifier may choose to accept. Validate
// accepts the method once it is revoked.
//
// The verifiers of go-credential-sdk refuse a revoked key from its revoked time
// on, whatever the reason (CID 1.0 §2.2), for everything it signed, before that
// time too. Only a verifier that names the reason as one it accepts
// (vc.WithAcceptRevokedKeys, didresolver.AcceptRevokedKeys) keeps
// the key, until it expires; keyCompromise and no reason cannot be named, and
// take a rule of the verifier's own (vc.WithAcceptKey). The
// methods stay in the relationship arrays for those verifiers, and so that a
// revocation still ahead takes effect at its own time: a verifier only finds a
// key the relationship lists.
//
// A zero revokedAt is the current time. The time is written in UTC with the
// fraction of a second dropped; a time taken from the document keeps its zone and
// fraction. When a method that holds the key is already revoked, the arguments give way
// to the revocations in the document:
//
//   - With another reason than keyCompromise, every form gets the earliest time
//     with the hardest reason among them: keyCompromise, then no reason, then
//     any other.
//   - As keyCompromise, every form gets that reason with the earliest time. A
//     time still ahead and later than revokedAt becomes revokedAt: verifiers
//     accept the key until then, and it has leaked. A time already past is not
//     moved later (CID 1.0 §2.2: once set, it is not expected to be updated);
//     when the forms have different past times, all get the earliest.
//
// When every form already has that revocation, the call wraps ErrAlreadyRevoked
// and changes nothing.
func (doc *DIDDocument) RevokeVerificationMethod(kid string, reason string, revokedAt time.Time) error {
	if doc == nil {
		return fmt.Errorf("document is nil")
	}
	if kid == "" {
		return fmt.Errorf("kid is required")
	}
	if reason == "" {
		return fmt.Errorf("reason is required")
	}

	i := doc.indexOfMethod(kid)
	if i < 0 {
		return fmt.Errorf("verification method not found: %s", errtext.Quote(kid))
	}

	held := doc.formsOf(i)
	r, changes := revocationFor(doc.methodsAt(held), reason, revokedTime(revokedAt), time.Now())
	if !changes {
		return fmt.Errorf("%w: %s at %s (reason: %s)", ErrAlreadyRevoked,
			errtext.Quote(doc.VerificationMethod[i].Id), r.at.UTC().Format(time.RFC3339), errtext.Quote(r.reason))
	}
	doc.setRevocation(held, r)

	return nil
}

// AddVerificationMethodPurposes grants the given purposes to a VM by adding
// it to each relationship array. Idempotent: existing refs are not duplicated. A
// document that has no @context gets one, also when it already lists the VM.
// A VM whose key is revoked, in any form the document publishes it in, cannot be
// granted new purposes.
func (doc *DIDDocument) AddVerificationMethodPurposes(kid string, purposes []VerificationPurpose) error {
	if doc == nil {
		return fmt.Errorf("document is nil")
	}
	if kid == "" {
		return fmt.Errorf("kid is required")
	}
	if len(purposes) == 0 {
		return fmt.Errorf("purposes is required")
	}

	i := doc.indexOfMethod(kid)
	if i < 0 {
		return fmt.Errorf("verification method not found: %s", errtext.Quote(kid))
	}
	for _, j := range doc.formsOf(i) {
		if vm := doc.VerificationMethod[j]; vm.Revoked != nil {
			return fmt.Errorf("the public key is revoked: verification method %s holds it", errtext.Quote(vm.Id))
		}
	}
	if err := validatePurposes(purposes); err != nil {
		return err
	}

	for _, p := range purposes {
		if err := doc.addPurpose(p, kid); err != nil {
			return err
		}
	}
	doc.fillContext()

	return nil
}

// RemoveVerificationMethodPurposes revokes the given purposes from a VM by
// removing it from each relationship array. Idempotent: missing refs are
// silently ignored. A document that has no @context gets one, also when no list
// names the VM.
//
// It refuses to take the last method out of a purpose, revoked or not, and then
// changes nothing: CID 1.0 §2.3.1 and §2.3.2 ask for one or more methods. To
// move a purpose, grant it to the other method first.
func (doc *DIDDocument) RemoveVerificationMethodPurposes(kid string, purposes []VerificationPurpose) error {
	if doc == nil {
		return fmt.Errorf("document is nil")
	}
	if kid == "" {
		return fmt.Errorf("kid is required")
	}
	if len(purposes) == 0 {
		return fmt.Errorf("purposes is required")
	}
	if doc.FindVerificationMethod(kid) == nil {
		return fmt.Errorf("verification method not found: %s", errtext.Quote(kid))
	}
	if err := validatePurposes(purposes); err != nil {
		return err
	}

	lists := map[VerificationPurpose][]string{
		PurposeAuthentication:  doc.Authentication,
		PurposeAssertionMethod: doc.AssertionMethod,
	}
	for _, p := range purposes {
		if len(lists[p]) > 0 && len(removeRefNormalized(lists[p], kid, doc.Id)) == 0 {
			return fmt.Errorf("%s would list no verification method without %s: give the purpose to another method first",
				p, errtext.Quote(kid))
		}
	}

	for _, p := range purposes {
		if err := doc.removePurpose(p, kid); err != nil {
			return err
		}
	}
	doc.fillContext()

	return nil
}

// vmTypeFor returns the suite a VM must be published under, derived from its
// key material field: publicKeyHex is secp256k1, publicKeyMultibase is a
// P-256 Multikey, publicKeyJwk is a JsonWebKey, whose shape checkPublicJWK
// checks. A VM carrying none of them, or more than one, is rejected (model.go
// declares the fields mutually exclusive).
func vmTypeFor(vm VerificationMethod) (string, error) {
	var present []string
	if vm.PublicKeyHex != "" {
		present = append(present, formHex)
	}
	if vm.PublicKeyMultibase != "" {
		present = append(present, formMultibase)
	}
	if len(vm.PublicKeyJwk) > 0 {
		present = append(present, formJWK)
	}
	if len(present) > 1 {
		return "", fmt.Errorf("verification method must have one key field, not both %s", strings.Join(present, " and "))
	}

	switch formOf(vm) {
	case formJWK:
		if err := checkPublicJWK(vm.PublicKeyJwk); err != nil {
			return "", err
		}

		return jsonWebKeyVMType, nil
	case formHex:
		return secp256k1VMType, nil
	case formMultibase:
		return multikeyVMType, nil
	default:
		return "", fmt.Errorf("verification method must have one of publicKeyHex, publicKeyMultibase or publicKeyJwk")
	}
}

// checkPublished refuses a publicKeyMultibase that is no public key and a
// publicKeyHex of the size of a private key: what a document holds becomes public
// and stays so. vmTypeFor has checked publicKeyJwk.
func checkPublished(vm VerificationMethod) error {
	var err error
	switch formOf(vm) {
	case formHex:
		err = checkNotPrivateHex(vm.PublicKeyHex)
	case formMultibase:
		err = checkPublicMultikey(vm.PublicKeyMultibase)
	}
	if err != nil {
		return fmt.Errorf("%w; a private key must never be published", err)
	}

	return nil
}

// fillContext gives a document that declares no context the context of a new one.
// DIDDocument always writes @context, and DID Core 1.0 §6.3.1 has a producer of
// JSON-LD include it, with did/v1 first. What a document declares keeps its order
// and bytes: its hash covers it.
func (doc *DIDDocument) fillContext() {
	if len(doc.Context) == 0 {
		doc.Context = documentContext(doc.VerificationMethod)
	}
}

// ensureContext appends ctx to @context unless it is empty or already there, since a
// document should define the terms it uses (DID Core 1.0 §6.3.1) and
// GenerateDIDDocument only sees the VMs present at creation.
func (doc *DIDDocument) ensureContext(ctx string) {
	doc.fillContext()
	if ctx == "" || slices.Contains(doc.Context, ctx) {
		return
	}

	doc.Context = append(slices.Clip(doc.Context), ctx)
}

// methodsAt returns the methods at the given indexes.
func (doc *DIDDocument) methodsAt(indexes []int) []VerificationMethod {
	out := make([]VerificationMethod, 0, len(indexes))
	for _, i := range indexes {
		out = append(out, doc.VerificationMethod[i])
	}

	return out
}

// validatePurposes rejects unknown purposes before any mutation happens.
func validatePurposes(purposes []VerificationPurpose) error {
	for _, p := range purposes {
		if !slices.Contains(supportedPurposes, p) {
			return fmt.Errorf("unsupported purpose: %s", errtext.Quote(string(p)))
		}
	}

	return nil
}

func (doc *DIDDocument) addPurpose(p VerificationPurpose, kid string) error {
	if !slices.Contains(supportedPurposes, p) {
		return fmt.Errorf("unsupported purpose: %s", errtext.Quote(string(p)))
	}

	switch p {
	case PurposeAuthentication:
		doc.Authentication = addRefNormalized(doc.Authentication, kid, doc.Id)
	case PurposeAssertionMethod:
		doc.AssertionMethod = addRefNormalized(doc.AssertionMethod, kid, doc.Id)
	}

	return nil
}

func (doc *DIDDocument) removePurpose(p VerificationPurpose, kid string) error {
	if !slices.Contains(supportedPurposes, p) {
		return fmt.Errorf("unsupported purpose: %s", errtext.Quote(string(p)))
	}

	switch p {
	case PurposeAuthentication:
		doc.Authentication = removeRefNormalized(doc.Authentication, kid, doc.Id)
	case PurposeAssertionMethod:
		doc.AssertionMethod = removeRefNormalized(doc.AssertionMethod, kid, doc.Id)
	}

	return nil
}

// addRefNormalized rewrites every entry in arr to canonical form, dedupes,
// then appends `kid` (also canonicalised) if not already present.
func addRefNormalized(arr []string, kid, did string) []string {
	target := canonicalVMID(did, kid)
	seen := make(map[string]struct{}, len(arr)+1)
	out := make([]string, 0, len(arr)+1)
	for _, x := range arr {
		c := canonicalVMID(did, x)
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	if _, dup := seen[target]; !dup {
		out = append(out, target)
	}

	return out
}

// removeRefNormalized rewrites entries to canonical form, dedupes, then drops
// any entry that matches kid (compared against canonical). Caller may pass
// kid as fragment ("#key-2") or full URL — both resolve to the same VM. A list
// with no entry comes back as it is: nil and [] have different document hashes.
func removeRefNormalized(arr []string, kid, did string) []string {
	if len(arr) == 0 {
		return arr
	}

	target := canonicalVMID(did, kid)
	seen := make(map[string]struct{}, len(arr))
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		c := canonicalVMID(did, x)
		if c == target {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}

	return out
}

// purposesOf returns the purposes that list any of the methods at the given
// indexes.
func (doc *DIDDocument) purposesOf(indexes []int) []VerificationPurpose {
	ids := make(map[string]struct{}, len(indexes))
	for _, i := range indexes {
		ids[canonicalVMID(doc.Id, doc.VerificationMethod[i].Id)] = struct{}{}
	}

	return doc.purposesListing(ids)
}

// purposesListing returns the purposes whose list names any of ids, which are in
// the full form canonicalVMID gives.
func (doc *DIDDocument) purposesListing(ids map[string]struct{}) []VerificationPurpose {
	lists := func(refs []string) bool {
		return slices.ContainsFunc(refs, func(ref string) bool {
			_, ok := ids[canonicalVMID(doc.Id, ref)]
			return ok
		})
	}

	out := []VerificationPurpose{}
	if lists(doc.Authentication) {
		out = append(out, PurposeAuthentication)
	}
	if lists(doc.AssertionMethod) {
		out = append(out, PurposeAssertionMethod)
	}

	return out
}

// nextSequentialKid returns the next sequential "#key-N" id based on the
// highest N found in the document's verification methods.
func (doc *DIDDocument) nextSequentialKid() string {
	maxN := 0
	for _, vm := range doc.VerificationMethod {
		frag := strings.TrimPrefix(vm.Id, doc.Id)
		if !strings.HasPrefix(frag, "#key-") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(frag, "#key-"))
		if err != nil {
			continue
		}
		if n > maxN {
			maxN = n
		}
	}

	return doc.Id + fmt.Sprintf("#key-%d", maxN+1)
}
