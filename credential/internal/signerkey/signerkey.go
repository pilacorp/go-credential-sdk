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

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/didmemo"
	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/tokenkey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vmurl"
	"github.com/pilacorp/go-credential-sdk/digitalcredential/didresolver"
	"github.com/pilacorp/go-credential-sdk/jose"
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
	// Header is the JOSE header the signature covers. The COSE route, whose
	// header parameters the SDK reads by number, gives the protected kid alone.
	Header map[string]interface{}
	// MatchHeaderIss holds the iss in Header to the signer: set for a vc+jwt or
	// vc+sd-jwt, since VC-JOSE-COSE §4.1.2 states the match for the issuer only.
	// Elsewhere the SDK does not read a header iss.
	MatchHeaderIss bool
	// TokenKey holds the type of the key to VC-JOSE-COSE §4.2 (tokenkey.Check): set for
	// the formats of that specification, so not for a VC 1.1 JWT or a JwtProof2020.
	TokenKey bool
	Purpose  Purpose
	// Kid is the header's key ID; it may be relative to iss. Empty means the
	// signature names no key, and each key the signer lists for the purpose
	// is tried (unnamedKey). The VC-JWT and COSE routes refuse an empty kid
	// before Verify; JwtProof2020 passes one through.
	Kid string
	// Budget counts those tries across the signatures of one verification;
	// nil gives this signature a budget of its own.
	Budget *KeyBudget
	// OwnDIDKey takes only a key that the signer's own DID document defines
	// under a DID URL. A JwtProof2020 proof sets it: like the other proofs of a
	// JSON document, it verifies with a DID URL only.
	OwnDIDKey bool
	// AcceptKey is the verifier's rule for the key's revoked and expires, nil for
	// the default (VerificationMethodEntry.RequireUsableToVerify).
	AcceptKey didresolver.AcceptKeyFunc
}

// Check verifies the format's signature with the public key of the
// verification method the claims name, under alg, the JOSE algorithm that
// key requires.
type Check func(publicKey *ecdsa.PublicKey, alg string) error

// Verify runs the vc-jose-cose key rules. The signer is the claims' issuer
// (AssertionMethod) or holder (Authentication), checked against iss in the
// claims and, with MatchHeaderIss, in Header (§4.1.2); the kid may be relative
// to iss in the claims. A presentation that names neither holder nor iss is
// signed by the document its kid names (signerOfKid). The signer's document must
// be the one asked for, and the key is looked up under the purpose.
//
// CID 1.0 §2.3 lets that document list a key another document defines, and §3.3
// then takes the key from the other one, which must list it for the purpose too.
// It is resolved only once the signer's is seen to list the key (requireListed).
//
// check runs the format's own signature check. Whether the key is revoked or
// expired, in either document, is judged only after it succeeds. A Signed whose
// Purpose is neither AssertionMethod nor Authentication is refused first.
func Verify(ctx context.Context, resolver verificationmethod.ResolverProvider, s Signed, check Check) error {
	// The key is looked up and authorized under the purpose, so without one
	// nothing below means anything; refuse before any DID is resolved.
	if s.Purpose != AssertionMethod && s.Purpose != Authentication {
		return fmt.Errorf("%s signature has no proof purpose: it must be checked under assertionMethod or authentication", s.Format)
	}
	if resolver == nil {
		return fmt.Errorf("document resolver is not configured")
	}

	signer, err := s.signer()
	if err != nil {
		return err
	}
	kid, err := ResolveKid(s.Kid, s.Registered, s.OwnDIDKey)
	if err != nil {
		return err
	}

	doc, err := resolver.ResolveDocument(ctx, signer)
	if err != nil {
		return fmt.Errorf("failed to resolve DID document for signer %q: %w", errtext.Clip(signer), err)
	}
	if err := verificationmethod.RequireDocumentOf(doc, signer); err != nil {
		return err
	}
	var held *verificationmethod.VerificationMethodEntry // the signer's copy of another document's method
	if other := s.otherDocument(kid, signer); other != "" {
		if held, err = requireListed(doc, s.Purpose.String(), kid); err != nil {
			return err
		}
		if doc, err = resolver.ResolveDocument(ctx, other); err != nil {
			return fmt.Errorf("failed to resolve the document of verification method %q, which the document of signer %q lists: %w", errtext.Clip(kid), errtext.Clip(signer), err)
		}
		if err := verificationmethod.RequireDocumentOf(doc, other); err != nil {
			return err
		}
	}
	// Strict-purpose check (always on): credentials use proofPurpose =
	// assertionMethod, presentations use authentication.
	allowed := func(vm *verificationmethod.VerificationMethodEntry) error {
		return RequireAllowedKey(doc, vm, s.Purpose.String(), s.AcceptKey)
	}
	var vm *verificationmethod.VerificationMethodEntry
	if kid == "" {
		vm, err = unnamedKey(doc, signer, s, check, allowed, didmemo.Of(resolver))
	} else {
		vm, err = keyFor(doc, signer, s, kid, check)
	}
	if err != nil {
		return err
	}

	// iat is a NumericDate (RFC 7519 §2, §4.1.6); on the vc+jwt, vc+sd-jwt,
	// VC 1.1 JWT, vp+jwt, vp+sd-jwt and VP 1.1 JWT routes this is the only
	// reader that refuses one of another type. The key is not judged by it.
	if _, _, err := jwtutil.NumericClaim(s.Registered, "iat"); err != nil {
		return err
	}
	if held != nil {
		if err := held.RequireUsableToVerify(s.AcceptKey); err != nil {
			return fmt.Errorf("in the document of signer %q: %w", errtext.Clip(signer), err)
		}
	}
	return allowed(vm)
}

// otherDocument returns the document kid names when that is not the signer's, else
// "": also for a kid with no fragment, which names none.
func (s Signed) otherDocument(kid, signer string) string {
	document, err := vmurl.Document(kid)
	if err != nil || document == signer || s.OwnDIDKey {
		return "" // keyFor judges the kid in the signer's document
	}
	return document
}

// requireListed checks that the document of a signer lists url, a key another
// document defines, under purpose. It returns the copy of the method doc may
// hold under it or in verificationMethod, else nil. Only its revoked and expires
// count: CID 1.0 §3.3 takes the method from "the external" document.
func requireListed(doc *verificationmethod.DIDDocument, purpose, url string) (*verificationmethod.VerificationMethodEntry, error) {
	if err := verificationmethod.EnsureVMAuthorizedForPurpose(doc, url, purpose); err != nil {
		return nil, fmt.Errorf("failed to resolve verification method: %w", err)
	}
	held, err := doc.MethodFor(purpose, url)
	if errors.Is(err, verificationmethod.ErrMethodNotFound) {
		return nil, nil // listed by reference
	}
	return held, err
}

// signer returns the identifier whose document lists the key: the one the claims name
// (SignerOf), or for a presentation that names none, the one of its kid. With
// MatchHeaderIss, an iss in the header must name the same one.
func (s Signed) signer() (string, error) {
	signer, err := SignerOf(s.Format, s.Claims, s.Registered, s.Purpose)
	onlyKid := s.Purpose == Authentication && errors.Is(err, ErrNoSigner)
	if err != nil && !onlyKid {
		return "", err
	}

	if onlyKid {
		if signer, err = signerOfKid(s); err != nil {
			return "", err
		}
	}
	if s.MatchHeaderIss {
		headerIss, err := jwtutil.Iss(s.Header)
		if err != nil {
			return "", fmt.Errorf("%s header %w", s.Format, err)
		}
		if headerIss != "" && headerIss != signer {
			return "", fmt.Errorf("%s header iss %q does not match signer %q: %w", s.Format, errtext.Clip(headerIss), errtext.Clip(signer), jose.ErrMalformed)
		}
	}
	return signer, nil
}

// keyFor checks the signature with the key the document lists under kid for
// the purpose: CID 1.0 §3.3, as the Data Integrity routes check it, holds the
// method and the document to the DID the kid names, and the key must be one
// the format signs with. With TokenKey, the method must be one that may sign a token
// of signer.
func keyFor(doc *verificationmethod.DIDDocument, signer string, s Signed, kid string, check Check) (*verificationmethod.VerificationMethodEntry, error) {
	vm, err := doc.MethodFor(s.Purpose.String(), kid)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve verification method: %w", err)
	}
	if s.OwnDIDKey {
		if _, err := verificationmethod.DIDFromVerificationMethodURL(vm.ID); err != nil {
			return nil, err
		}
	}
	if err := verificationmethod.RequireController(doc, vm); err != nil {
		return nil, err
	}
	if s.TokenKey {
		if err := tokenkey.Check(signer, tokenkey.Method{ID: vm.ID, Type: vm.Type, HasJWK: vm.PublicKeyJwk != nil,
			HexKey: vm.PublicKeyHex, MultibaseKey: vm.PublicKeyMultibase}); err != nil {
			return nil, fmt.Errorf("%w: %w", err, verificationmethod.ErrMethodNotFound)
		}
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
// whose signature check passes is the signer's key. The document may list that
// key under several ids and one of them revoked, so when allowed refuses the id
// found, one that lists the same key and that allowed accepts stands for it
// (sameKeyAllowed); with none, Verify refuses the id found. memo, the verification's
// didmemo.Table (nil when there is none), gives the key that verified the last
// such signature of signer: it is tried first, so N credentials of one issuer
// in a presentation cost one check each after the first, as with kid. The
// Table answers signer with one document, so the id it gives is the one this
// search would end at for the same public key.
func unnamedKey(doc *verificationmethod.DIDDocument, signer string, s Signed, check Check, allowed func(*verificationmethod.VerificationMethodEntry) error, memo *didmemo.Table) (*verificationmethod.VerificationMethodEntry, error) {
	ids := doc.AssertionMethod
	if s.Purpose == Authentication {
		ids = doc.Authentication
	}
	if len(ids) > maxUnnamedKeys {
		return nil, fmt.Errorf("%s names no kid and %q lists %d keys under %s; at most %d are tried: name the signing key in kid: %w",
			s.Format, errtext.Clip(signer), len(ids), s.Purpose, maxUnnamedKeys, ErrTooManyKeyTries)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("%s names no kid and %q lists no key under %s: %w", s.Format, errtext.Clip(signer), s.Purpose, verificationmethod.ErrMethodNotFound)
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
	causes := make([]error, 0, len(order))
	for _, id := range order {
		if budget.left == 0 {
			return nil, fmt.Errorf("%s names no kid and the %d keys one verification may try for such signatures are used up: name the signing key in kid: %w",
				s.Format, maxUnnamedKeys, ErrTooManyKeyTries)
		}
		budget.left--
		vm, err := keyFor(doc, signer, s, id, check)
		if err != nil {
			causes = append(causes, err)
			continue
		}
		if allowed(vm) != nil {
			other, otherID := sameKeyAllowed(doc, signer, s, ids, vm, allowed)
			if other == nil {
				return vm, nil
			}
			vm, id = other, otherID
		}
		memo.RememberKey(signer, s.Purpose.String(), id)
		return vm, nil
	}
	// With one candidate its own failure is the reason; with several, which
	// one the issuer meant is not known, so none is named in the text, and
	// each key's failure stays reachable through errors.Is and errors.As.
	if len(ids) == 1 {
		return nil, fmt.Errorf("%s names no kid and the one %s key of %q is refused: %w", s.Format, s.Purpose, errtext.Clip(signer), causes[0])
	}
	return nil, &noKeyVerifiesError{
		text:   fmt.Sprintf("%s names no kid and no %s key of %q verifies its signature", s.Format, s.Purpose, errtext.Clip(signer)),
		causes: causes,
	}
}

// sameKeyAllowed returns the first of ids that lists the public key of vm and
// that allowed accepts, nil when there is none. It compares keys and checks no
// signature, so it takes nothing from the KeyBudget.
func sameKeyAllowed(doc *verificationmethod.DIDDocument, signer string, s Signed, ids []string, vm *verificationmethod.VerificationMethodEntry, allowed func(*verificationmethod.VerificationMethodEntry) error) (*verificationmethod.VerificationMethodEntry, string) {
	want, err := verificationmethod.ECPubFromVM(vm)
	if err != nil {
		return nil, ""
	}
	sameKey := func(publicKey *ecdsa.PublicKey, _ string) error {
		if !want.Equal(publicKey) {
			return errors.New("another key")
		}
		return nil
	}
	for _, id := range ids {
		if other, err := keyFor(doc, signer, s, id, sameKey); err == nil && allowed(other) == nil {
			return other, id
		}
	}
	return nil, ""
}

// noKeyVerifiesError refuses a signature that names no kid when every listed
// key failed. Its text names none of them; Unwrap gives each key's failure.
type noKeyVerifiesError struct {
	text   string
	causes []error
}

func (e *noKeyVerifiesError) Error() string   { return e.text }
func (e *noKeyVerifiesError) Unwrap() []error { return e.causes }

// JSONProofKey is verificationmethod.ResolveSigningVM for a proof on a JSON
// document, which Verify takes with a DID URL only (Signed.OwnDIDKey). A pin that
// is no DID URL of a key is refused before any document is resolved; the key the
// SDK picks itself is checked once it is known. The error wraps ErrMethodNotFound.
func JSONProofKey(ctx context.Context, did string, purpose Purpose, pinnedKid string, resolver verificationmethod.ResolverProvider) (*verificationmethod.VerificationMethodEntry, string, error) {
	if pinnedKid != "" {
		// Resolve exactly the DID URL we checked. Only tokens can use a bare URN as a key ID.
		pinnedKid = verificationmethod.NormalizeVerificationMethodURL(did, pinnedKid)
		if _, err := verificationmethod.DIDFromVerificationMethodURL(pinnedKid); err != nil {
			return nil, "", err
		}
	}
	vm, url, err := verificationmethod.ResolveSigningVM(ctx, did, purpose.String(), pinnedKid, resolver)
	if err != nil {
		return nil, "", err
	}
	if _, err := verificationmethod.DIDFromVerificationMethodURL(url); err != nil {
		return nil, "", err
	}
	return vm, url, nil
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
// from a JWT's typ or the COSE route taken, and the payload may carry
// another. The payload decides, not the declaration: the declaration is
// written by whoever signs while the parsers route on the payload's own
// vc/vp claim or type, so letting it win would let a key granted only
// authentication sign a document every consumer then reads as a credential.
// A declaration contradicting the payload is refused with jose.ErrMalformed
// rather than ignored;
// when only one of the two speaks, that one answers, and Unstated means
// neither does. declaredBy names the declaration in the error. carried is
// what the route's reader found in the payload: FromBody on the JWT route,
// FromType on the COSE route.
func Settle(declared Purpose, declaredBy string, carried Purpose) (Purpose, error) {
	switch {
	case carried != Unstated && declared != Unstated && carried != declared:
		return Unstated, fmt.Errorf("%s implies proofPurpose %q but its payload is a %s: %w",
			declaredBy, declared, carried.Kind(), jose.ErrMalformed)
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

// SignerOf returns the DID whose key signed the document, and refuses an iss
// claim that disagrees with the property that names the signer. claims is the
// document; registered holds iss (Signed.Registered). Verify looks the key up
// in this DID; a caller that must know the signer before any DID is resolved
// asks it here.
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
func SignerOf(format string, claims, registered map[string]interface{}, purpose Purpose) (string, error) {
	// A credential names its signer in issuer, a presentation in holder.
	field := "holder"
	if purpose == AssertionMethod {
		field = "issuer"
	}

	// VC 1.1 keeps the document under a vc/vp claim; read the property there
	// when it exists, so a nested issuer cannot disagree with iss unnoticed.
	// Picked before reading, so presence and value come from the same map.
	doc := claims
	inner, nested := claims["vc"].(map[string]interface{})
	if !nested {
		inner, nested = claims["vp"].(map[string]interface{})
	}
	if nested {
		doc = inner
	}

	// Two different questions, and conflating them let through the forgery
	// the switch below exists to stop. A field that is absent leaves the
	// signer to iss, which is fine. A field that is present but holds no DID,
	// an array or an object without a string id, is a document naming a signer
	// this function cannot compare, and treating that as absent let an attacker
	// sign with its own key, put its own DID in iss, and name the victim in
	// issuer: the mismatch branch needs claimed != "" and never ran.
	claimed := ""
	if raw, present := doc[field]; present {
		var err error
		if claimed, err = jwtutil.Party(field, raw); err != nil {
			return "", fmt.Errorf("%s %w", format, err)
		}
	}

	// The same questions for iss: absent leaves the signer to the field, present
	// must name a signer to compare (jwtutil.Iss).
	iss, err := jwtutil.Iss(registered)
	if err != nil {
		return "", fmt.Errorf("%s %w", format, err)
	}
	switch {
	case iss != "" && claimed != "" && iss != claimed:
		return "", fmt.Errorf("%s iss %q does not match %s %q: %w", format, errtext.Clip(iss), field, errtext.Clip(claimed), jose.ErrMalformed)
	case iss != "":
		return iss, nil
	case claimed != "":
		return claimed, nil
	}
	return "", fmt.Errorf("%s %w: both iss and %s are absent: %w", format, ErrNoSigner, field, jose.ErrMalformed)
}

// ErrNoSigner is wrapped by the error of SignerOf when the document has neither
// iss nor the property that names the signer.
var ErrNoSigner = errors.New("names no signer")

// signerOfKid returns the signer of a presentation that has neither holder nor
// iss: the document its kid names. VCDM 2.0 §4.13 makes holder optional and leaves
// the holder of a presentation without one to the securing mechanism. The kid must
// be absolute, as VC-JOSE-COSE §4.2 has it for a holder when iss is absent.
//
// The kid is then all that says who signed, so only one the signature covers
// is read (Signed.Header; RFC 7515 §6). Whoever holds the message can rewrite
// any other, and name another DID that lists the same public key.
//
// A holder beside vp is not read by SignerOf, but did-jwt-vc puts it in the
// object it decodes, which a JwtProof2020 body may be (jwtbind.Bind). The
// document then names a holder, and only iss would be compared with it.
func signerOfKid(s Signed) (string, error) {
	if _, named := s.Claims["holder"]; named {
		return "", fmt.Errorf("%s %w: iss and vp.holder are absent, and the holder beside vp is not compared with the key that signed: name the holder in iss, and in vp.holder too: %w",
			s.Format, ErrNoSigner, jose.ErrMalformed)
	}
	kid, _ := s.Header["kid"].(string)
	document, err := vmurl.Document(kid)
	want := "a full DID URL (did:...#key) or another absolute URL with a fragment"
	if s.OwnDIDKey {
		document, err = verificationmethod.DIDFromVerificationMethodURL(kid)
		want = "a full DID URL (did:...#key)"
	}
	if err != nil || document == "" {
		return "", fmt.Errorf("%s %w: both iss and holder are absent, and its signed header has no kid that is %s: %w",
			s.Format, ErrNoSigner, want, jose.ErrMalformed)
	}
	return document, nil
}

// ResolveKid makes a relative kid ("#key-1", "key-1") absolute against iss, a URL
// with no fragment (vmurl.Base). vc-jose-cose §4.2 requires an absolute kid when
// iss is absent, so a relative one without iss is refused before any DID is
// resolved. SignerOf has already required iss to name the signer, so the kid
// cannot point into another DID's document. Every route that verifies through
// Verify, JWT and COSE alike, reads a relative kid this way. ownDIDKey is
// Signed.OwnDIDKey: such a proof reads a "#fragment" only, any other kid as written.
func ResolveKid(kid string, registered map[string]interface{}, ownDIDKey bool) (string, error) {
	if !strings.HasPrefix(kid, "#") && (ownDIDKey || !vmurl.IsSegment(kid)) {
		return kid, nil
	}
	iss, _ := registered["iss"].(string)
	if iss == "" {
		want := "a full DID URL (did:...#key)"
		if !ownDIDKey {
			want += " or another absolute URL"
		}
		return "", fmt.Errorf("relative kid %q requires an iss claim; without one the kid must be %s: %w", errtext.Clip(kid), want, jose.ErrMalformed)
	}
	return vmurl.At(iss).Resolve(kid), nil
}

// RequireAllowedKey runs the key checks every route makes after the signature
// verifies: the key usable at the current time (RequireUsableToVerify, which
// says what accept does), and listed by doc for purpose, whatever accept says.
// The key is not judged by a time the signer writes, such as proof.created or iat.
func RequireAllowedKey(doc *verificationmethod.DIDDocument, vm *verificationmethod.VerificationMethodEntry, purpose string, accept didresolver.AcceptKeyFunc) error {
	if err := vm.RequireUsableToVerify(accept); err != nil {
		return err
	}
	return verificationmethod.EnsureVMAuthorizedForPurpose(doc, vm.ID, purpose)
}
