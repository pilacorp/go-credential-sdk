// Package signerkey holds the key rules W3C vc-jose-cose gives a document
// secured by one signer, as a JWT or as a COSE_Sign1: who the signer is, which
// DID document and verification method hold its key, and what that method
// must still allow once the signature verifies. VerifyJWT in common/jwt, the
// vc+cose and vp+cose routes and the JwtProof2020 proofs jsonmap checks all
// verify through Verify, so the rules cannot drift between the formats.
package signerkey

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didmemo"
	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// Purpose is the verification relationship a signature is checked under: a
// credential is signed under assertionMethod by its issuer, a presentation
// under authentication by its holder.
type Purpose int

const (
	// Unstated is what FromBody returns for a payload that names neither kind.
	Unstated Purpose = iota
	AssertionMethod
	Authentication
)

// String is the relationship's name in a DID document.
func (p Purpose) String() string {
	switch p {
	case AssertionMethod:
		return "assertionMethod"
	case Authentication:
		return "authentication"
	}
	return ""
}

// Kind names the document a purpose signs, for error text.
func (p Purpose) Kind() string {
	if p == AssertionMethod {
		return "credential"
	}
	return "presentation"
}

// Signed is what a secured document says about its signature. Format, "JWT",
// "COSE" or "JwtProof2020", leads the error texts.
type Signed struct {
	Format string
	Claims map[string]interface{} // the payload, as signed
	// Registered holds the iss and iat claims: the payload itself on the JWT
	// route, the protected CWT Claims header (RFC 9597) on the COSE route,
	// whose payload is the document alone.
	Registered map[string]interface{}
	Purpose    Purpose
	// Kid is the header's key ID; it may be relative to iss. Empty means the
	// signature names no key, and each key the signer lists for the purpose
	// is tried (unnamedKey). The VC-JWT and COSE routes refuse an empty kid
	// before Verify; JwtProof2020 passes one through.
	Kid string
	// Budget counts those tries across the signatures of one verification;
	// nil gives this signature a budget of its own.
	Budget *KeyBudget
}

// Check verifies the format's signature with the public key of the
// verification method the claims name, under alg, the JOSE algorithm that
// key requires.
type Check func(publicKey *ecdsa.PublicKey, alg string) error

// Verify runs the vc-jose-cose key rules. The signer is the claims' issuer
// (AssertionMethod) or holder (Authentication), checked against iss (§4.1.2);
// the kid may be relative to iss. The signer's DID document must be the one
// asked for, and the key is looked up under the purpose. check runs the
// format's own signature check; the revocation and purpose checks run only
// after it succeeds. A Signed whose Purpose is neither AssertionMethod nor
// Authentication is refused first.
func Verify(ctx context.Context, resolver verificationmethod.ResolverProvider, s Signed, check Check) error {
	// The key is looked up and authorized under the purpose, so without one
	// nothing below means anything; refuse before any DID is resolved.
	if s.Purpose != AssertionMethod && s.Purpose != Authentication {
		return fmt.Errorf("%s signature has no proof purpose: it must be checked under assertionMethod or authentication", s.Format)
	}
	if resolver == nil {
		return fmt.Errorf("document resolver is not configured")
	}

	signer, err := signerOf(s.Format, s.Claims, s.Registered, s.Purpose)
	if err != nil {
		return err
	}

	kid, err := ResolveKid(s.Kid, s.Registered)
	if err != nil {
		return err
	}

	doc, err := resolver.ResolveDocument(ctx, signer)
	if err != nil {
		return fmt.Errorf("failed to resolve DID document for issuer %q: %w", errtext.Clip(signer), err)
	}
	if err := verificationmethod.RequireDocumentOf(doc, signer); err != nil {
		return err
	}
	var vm *verificationmethod.VerificationMethodEntry
	if kid == "" {
		vm, err = unnamedKey(doc, signer, s, check, didmemo.Of(resolver))
	} else {
		vm, err = keyFor(doc, s, kid, check)
	}
	if err != nil {
		return err
	}

	// Strict-purpose check (always on): credentials use proofPurpose =
	// assertionMethod, presentations use authentication.
	signedAt, err := issuedAt(s.Registered)
	if err != nil {
		return err
	}
	return strictPurposeCheck(doc, vm, s.Purpose, signedAt)
}

// keyFor checks the signature with the key the document lists under kid for
// the purpose: CID 1.0 §3.3, as the Data Integrity routes check it, holds the
// method and the document to the DID the kid names, and the key must be one
// the format signs with.
func keyFor(doc *verificationmethod.DIDDocument, s Signed, kid string, check Check) (*verificationmethod.VerificationMethodEntry, error) {
	vm, err := doc.MethodFor(s.Purpose.String(), kid)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve verification method: %w", err)
	}
	if err := verificationmethod.RequireController(doc, vm); err != nil {
		return nil, err
	}
	kind, ok := verificationmethod.VMKeyKind(vm)
	if !ok {
		return nil, fmt.Errorf("verification method %q has an unrecognized key type", errtext.Clip(vm.ID))
	}
	alg, ok := JOSEAlg(kind)
	if !ok {
		return nil, fmt.Errorf("verification method %q: key kind %v is not supported for %s", errtext.Clip(vm.ID), kind, s.Format)
	}
	publicKey, err := verificationmethod.ECPubFromVM(vm)
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}
	if err := check(publicKey, alg); err != nil {
		return nil, err
	}
	return vm, nil
}

// maxUnnamedKeys bounds the keys tried for signatures that name none, per
// verification: each try is one signature check, and the signer writes its own
// DID document and the document its proofs, so without a bound a document of
// thousands of keys, or a proof set of thousands of copies of one such
// signature, would cost as many checks. A signer with more keys names the one
// it used in kid.
const maxUnnamedKeys = 16

// ErrTooManyKeyTries is jsonmap.ErrTooManyKeyTries, which documents it.
var ErrTooManyKeyTries = errors.New("too many keys to try for a signature that names no kid")

// KeyBudget is what is left of maxUnnamedKeys in one verification. Share one
// across the signatures of a document, not across documents or goroutines.
type KeyBudget struct{ left int }

// NewKeyBudget returns a full budget for one verification.
func NewKeyBudget() *KeyBudget { return &KeyBudget{left: maxUnnamedKeys} }

// unnamedKey finds the key of a signature whose header names none: RFC 7515
// §4.1.4 makes kid optional, and did-jwt, which writes the JWT that
// did-jwt-vc decodes into a JwtProof2020 proof, omits it and verifies by trying
// each key the signer's document lists for the purpose. Each candidate goes through keyFor, so a key the purpose does not
// list, another DID's key or a key of another curve is never one; the first
// whose signature check passes is the signer's key. memo, the verification's
// didmemo.Table (nil when there is none), gives the key that verified the last
// such signature of signer: it is tried first, so N credentials of one issuer
// in a presentation cost one check each after the first, as with kid. The
// Table answers signer with one document, so the key it gives is the first in
// that document's order whose check would pass for the same public key.
func unnamedKey(doc *verificationmethod.DIDDocument, signer string, s Signed, check Check, memo *didmemo.Table) (*verificationmethod.VerificationMethodEntry, error) {
	ids := doc.AssertionMethod
	if s.Purpose == Authentication {
		ids = doc.Authentication
	}
	if len(ids) > maxUnnamedKeys {
		return nil, fmt.Errorf("%s names no kid and %q lists %d keys under %s; at most %d are tried: name the signing key in kid: %w",
			s.Format, errtext.Clip(signer), len(ids), s.Purpose, maxUnnamedKeys, ErrTooManyKeyTries)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("%s names no kid and %q lists no key under %s", s.Format, errtext.Clip(signer), s.Purpose)
	}
	budget := s.Budget
	if budget == nil {
		budget = NewKeyBudget()
	}
	known := memo.Key(signer, s.Purpose.String())
	if !slices.Contains(ids, known) {
		known = ""
	}
	order := ids
	if known != "" {
		order = make([]string, 0, len(ids))
		order = append(order, known)
		for _, id := range ids {
			if id != known {
				order = append(order, id)
			}
		}
	}
	var lastErr error
	for _, id := range order {
		if budget.left == 0 {
			return nil, fmt.Errorf("%s names no kid and the %d keys one verification may try for such signatures are used up: name the signing key in kid: %w",
				s.Format, maxUnnamedKeys, ErrTooManyKeyTries)
		}
		budget.left--
		vm, err := keyFor(doc, s, id, check)
		if err == nil {
			memo.RememberKey(signer, s.Purpose.String(), id)
			return vm, nil
		}
		lastErr = err
	}
	// With one candidate its own failure is the reason; with several, which
	// one the issuer meant is not known, so none is named.
	if len(ids) == 1 {
		return nil, fmt.Errorf("%s names no kid and the one %s key of %q is refused: %w", s.Format, s.Purpose, errtext.Clip(signer), lastErr)
	}
	return nil, fmt.Errorf("%s names no kid and no %s key of %q verifies its signature", s.Format, s.Purpose, errtext.Clip(signer))
}

// JOSEAlg returns the JOSE algorithm for the key a verification method
// holds, and false for a key neither format signs with: both carry a 64-byte
// R||S ECDSA signature, so RSA is rejected.
func JOSEAlg(kind verificationmethod.KeyKind) (string, bool) {
	switch kind {
	case verificationmethod.KeySecp256k1:
		return "ES256K", true
	case verificationmethod.KeyP256:
		return "ES256", true
	}
	return "", false
}

// Accept puts raw, the signature a signer returned for one token, in the one
// form the token carries and checks it before the token is handed out: 64-byte
// r||s with a trailing recovery id trimmed, s folded to the low half (#99 item
// 14: one canonical signature per token, whatever made it), then verify, which
// checks it against pub over what was signed. A signer that does not hold the
// key still returns a well-formed signature, which would otherwise fail only
// at the verifier. format names the token in the size error: "JWS" or "COSE".
// Every signing path, JOSE and COSE, accepts its signature here.
func Accept(format string, pub *ecdsa.PublicKey, raw []byte, verify func(sig []byte) error) ([]byte, error) {
	sig := jwtutil.TrimRecoveryByte(raw)
	if n := len(sig); n != 64 {
		return nil, fmt.Errorf("signature must be 64-byte r||s (65 with a trailing recovery id is trimmed), got %d bytes: the signer returned another format, not a %s signature", n, format)
	}
	if err := RequireBound(pub); err != nil {
		return nil, err
	}
	sig = signer.LowSSignature(pub.Curve, sig)
	if err := verify(sig); err != nil {
		return nil, err
	}
	return sig, nil
}

// RequireBound refuses a nil key: a parsed token has no verification method
// to hold a new signature to, so it cannot be signed again. It also refuses a
// key that is not a point on its curve, which the signature is folded and
// checked on.
func RequireBound(pub *ecdsa.PublicKey) error {
	if pub == nil {
		return fmt.Errorf("no verification method is bound to check this signature: the token was parsed, not built — build it with New* to sign it")
	}
	if !eckey.IsPoint(pub) {
		return fmt.Errorf("verification method: %w", eckey.ErrNotPoint)
	}
	return nil
}

// Settle returns the purpose to verify under when the envelope declares one,
// from a JWT's typ, the COSE route taken or, for a JwtProof2020 proof, the
// kind of the document jsonmap verifies, and the payload may carry
// another. The payload decides, not the declaration: the declaration is
// written by whoever signs while the parsers route on the payload's own
// vc/vp claim or type, so letting it win would let a key granted only
// authentication sign a document every consumer then reads as a credential.
// A declaration contradicting the payload is refused rather than ignored;
// when only one of the two speaks, that one answers, and Unstated means
// neither does. declaredBy names the declaration in the error. carried is
// what the route's reader found in the payload: FromBody on the JWT route,
// FromType on the COSE route.
func Settle(declared Purpose, declaredBy string, carried Purpose) (Purpose, error) {
	switch {
	case carried != Unstated && declared != Unstated && carried != declared:
		return Unstated, fmt.Errorf("%s implies proofPurpose %q but its payload is a %s",
			declaredBy, declared, carried.Kind())
	case carried != Unstated:
		return carried, nil
	}
	return declared, nil
}

// FromBody reads the kind out of a JWT payload: the vc/vp claim of VC 1.1,
// else the type property of a vc-jose-cose payload (FromType). Carrying both
// claims is refused: the credential and the presentation parsers would each
// accept such a document as its own kind, so no single proofPurpose fits it.
func FromBody(format string, claims map[string]interface{}) (Purpose, error) {
	hasVC, hasVP, err := jwtutil.KindClaims(claims)
	switch {
	case err != nil:
		return Unstated, fmt.Errorf("%s %w", format, err)
	case hasVC:
		return AssertionMethod, nil
	case hasVP:
		return Authentication, nil
	}
	return FromType(format, claims)
}

// FromType reads the kind out of the type property of a vc-jose-cose
// payload (vcdm.TypeKind). The COSE route reads only this: a vc or vp claim is
// refused when the message is opened (joseenv.RefuseVCVPClaims), so it never
// reaches here.
func FromType(format string, claims map[string]interface{}) (Purpose, error) {
	vc, vp, err := vcdm.TypeKind(claims["type"])
	switch {
	case err != nil:
		return Unstated, fmt.Errorf("%s %w", format, err)
	case vc:
		return AssertionMethod, nil
	case vp:
		return Authentication, nil
	}
	return Unstated, nil
}

// signerOf returns the DID whose key signed the document, and refuses an iss
// claim that disagrees with the property that names the signer. claims is the
// document; registered holds iss (Signed.Registered).
//
// A credential is signed by its issuer, a presentation by its holder. Reading
// issuer off a presentation would let anyone name a signer the presentation
// never had, so the two are never crossed: hence the purpose argument.
//
// vc-jose-cose puts the unsecured VC/VP in the payload itself, so iss may be
// absent and the property alone names the signer. When both are present they
// MUST agree: "When issuer value is a string, iss value, if present, MUST
// match issuer value", and likewise against issuer.id when issuer is an
// object. VC 1.1 nests the document under a vc/vp claim; the same rule applies
// to the nested property.
func signerOf(format string, claims, registered map[string]interface{}, purpose Purpose) (string, error) {
	// A credential names its signer in issuer, a presentation in holder.
	field := "holder"
	if purpose == AssertionMethod {
		field = "issuer"
	}

	// VC 1.1 keeps the document under a vc/vp claim; read the property there
	// when it exists, so a nested issuer cannot disagree with iss unnoticed.
	// Picked before reading, so presence and value come from the same map.
	doc := claims
	if inner, ok := claims["vc"].(map[string]interface{}); ok {
		doc = inner
	} else if inner, ok := claims["vp"].(map[string]interface{}); ok {
		doc = inner
	}

	// A fourth door, opened by the gap between how this function reads the
	// property and how a consumer does. doc[field] matches one exact key, while
	// encoding/json matches a struct field case-insensitively, so "Holder" is
	// absent here and still lands in a Holder string `json:"holder"` downstream.
	// An attacker could sign with its own key, put its own DID in iss, and name
	// the victim under a key this function never looks at. EqualFold folds the
	// same way encoding/json does, including the ſ in "iſſuer".
	for k := range doc {
		if k != field && strings.EqualFold(k, field) {
			return "", fmt.Errorf("%s carries %q, which differs from %s only by case", format, k, field)
		}
	}

	// Two different questions, and conflating them opened a third door to the
	// forgery the switch below exists to stop. A field that is absent leaves the
	// signer to iss, which is fine. A field that is present but holds no DID,
	// an array or an object without a string id, is a document naming a signer
	// this function cannot compare, and treating that as absent let an attacker
	// sign with its own key, put its own DID in iss, and name the victim in
	// issuer: the mismatch branch needs claimed != "" and never ran.
	raw, present := doc[field]
	claimed := didFromClaim(raw)
	if present && claimed == "" {
		return "", fmt.Errorf("%s %s must be a string or an object with a string id, got %T",
			format, field, raw)
	}

	iss, _ := registered["iss"].(string)
	switch {
	case iss != "" && claimed != "" && iss != claimed:
		return "", fmt.Errorf("%s iss %q does not match %s %q", format, errtext.Clip(iss), field, errtext.Clip(claimed))
	case iss != "":
		return iss, nil
	case claimed != "":
		return claimed, nil
	}
	return "", fmt.Errorf("%s names no signer: both iss and %s are absent", format, field)
}

// ResolveKid resolves a relative kid ("#fragment") against iss, a DID with no
// fragment, by appending it. vc-jose-cose §4.2 requires an absolute kid when
// iss is absent, so a relative one without iss is refused before any DID is
// resolved. signerOf has already required iss to name the signer, so the kid
// cannot point into another DID's document. Every route that verifies through
// Verify, JWT and COSE alike, reads a relative kid this way.
func ResolveKid(kid string, registered map[string]interface{}) (string, error) {
	if !strings.HasPrefix(kid, "#") {
		return kid, nil
	}
	iss, _ := registered["iss"].(string)
	if iss == "" {
		return "", fmt.Errorf("relative kid %q requires an iss claim", errtext.Clip(kid))
	}
	return iss + kid, nil
}

// didFromClaim reads a DID out of a property the data model allows in two
// shapes: a bare string, or an object carrying it under id.
func didFromClaim(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case map[string]interface{}:
		if id, ok := t["id"].(string); ok {
			return id
		}
	}
	return ""
}

// issuedAt extracts iat (issued at) as UTC time when present, and returns
// (nil, nil) when it is absent.
//
// There is deliberately no fallback to validFrom. iat is when the document was
// signed; validFrom is when the document starts being true. The only caller is
// the soft-revocation check, "was this signed before the key was revoked", and
// a credential may state a validFrom long after it was signed, or long before.
// Substituting one for the other answers a different question and answers it
// silently.
func issuedAt(registered map[string]interface{}) (*time.Time, error) {
	sec, ok, err := jwtutil.NumericClaim(registered, "iat")
	if err != nil || !ok {
		return nil, err
	}
	tm := time.Unix(sec, 0).UTC()
	return &tm, nil
}

// strictPurposeCheck mirrors the post-crypto checks used by jsonmap.VerifyProof
// for embedded ECDSA proofs. JWT and COSE carry no proof.created field, so the
// timestamp check is omitted here: verifiers that need it should encode the
// signing time as iat and add their own enforcement.
func strictPurposeCheck(doc *verificationmethod.DIDDocument, vm *verificationmethod.VerificationMethodEntry, purpose Purpose, signedAt *time.Time) error {
	if err := vm.RequireNotExpiredAt(time.Now()); err != nil {
		return err
	}
	if verificationmethod.IsHardRevocationReason(vm.RevocationReason) {
		return fmt.Errorf("verification method %q revoked with hard reason %q", errtext.Clip(vm.ID), errtext.Clip(vm.RevocationReason))
	}
	if vm.Revoked != nil {
		if signedAt == nil {
			return fmt.Errorf("verification method %q was revoked at %s (missing iat for time-based revocation check)",
				errtext.Clip(vm.ID), vm.Revoked.UTC().Format(time.RFC3339))
		}
		if !signedAt.Before(*vm.Revoked) {
			return fmt.Errorf("verification method %q was revoked at %s; iat %s is not earlier",
				errtext.Clip(vm.ID), vm.Revoked.UTC().Format(time.RFC3339), signedAt.UTC().Format(time.RFC3339))
		}
	}

	return verificationmethod.EnsureVMAuthorizedForPurpose(doc, vm.ID, purpose.String())
}
