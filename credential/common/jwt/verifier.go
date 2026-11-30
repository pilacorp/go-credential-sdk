package jwt

import (
	"context"
	"fmt"
	"strings"
	"time"

	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// JWTVerifier handles JWT verification operations. It always enforces the
// strict-purpose check after crypto verification.
type JWTVerifier struct {
	docResolver verificationmethod.ResolverProvider
}

// VerifierOption mutates JWTVerifier construction.
type VerifierOption func(*JWTVerifier)

func NewJWTVerifier(
	docResolver verificationmethod.ResolverProvider,
	opts ...VerifierOption,
) *JWTVerifier {
	v := &JWTVerifier{
		docResolver: docResolver,
	}
	for _, opt := range opts {
		opt(v)
	}
	return v
}

// VerifyJWT verifies a JWT token. The cryptographic check goes through
// jose/jws.Verify, which applies the stricter parsing the jose module
// enforces: strict base64url (no pad-bit aliases), UTF-8 header, crit
// rejection, and a header size bound.
func (v *JWTVerifier) VerifyJWT(tokenString string) error {
	// Read the header before the crypto check to get kid and determine
	// purpose and signer. jws.UnverifiedHeader applies the same structural
	// checks jws.Verify does, so a token that passes here will not fail
	// structurally at verification.
	jwsHeader, err := jws.UnverifiedHeader(tokenString)
	if err != nil {
		return fmt.Errorf("invalid JWT: %w", err)
	}
	// UnverifiedHeader checks the header's shape, not whether alg is one the
	// SDK verifies with. Refuse it before resolving any DID, so a token with
	// alg none, HS256 or RS256 costs no network call and the error names the
	// algorithm rather than a resolver failure.
	if alg := jwsHeader.Alg(); alg != AlgES256K && alg != AlgES256 {
		return fmt.Errorf("unsupported algorithm: %.64q", fmt.Sprint(jwsHeader["alg"]))
	}

	kid := jwsHeader.Kid()
	if kid == "" {
		return fmt.Errorf("kid not found in header")
	}

	if v.docResolver == nil {
		return fmt.Errorf("document resolver is not configured")
	}

	// Convert the jws.Header to the map form the existing helper functions
	// expect. The header is untrusted until jws.Verify succeeds.
	header := map[string]interface{}(jwsHeader)

	// The payload is decoded once, here, and read by the purpose helpers.
	// The DID to resolve is the body's signer for this proof purpose, not
	// the kid prefix: a kid naming another DID must not pick the key.
	// UnverifiedHeader has already refused a token that is not three parts.
	parts := strings.SplitN(tokenString, ".", 3)
	body, err := decodePayload(parts[1])
	if err != nil {
		return err
	}

	purpose, perr := jwtProofPurpose(header, body)
	if perr != nil {
		return perr
	}

	issuer, kid, err := SignerAndKid(body, purpose, kid)
	if err != nil {
		return err
	}

	doc, derr := v.docResolver.ResolveDocument(context.Background(), issuer)
	if derr != nil {
		return fmt.Errorf("failed to resolve DID document for issuer %.64q: %w", issuer, derr)
	}
	vm, verr := verificationmethod.FindVerificationMethod(doc, kid)
	if verr != nil {
		return fmt.Errorf("failed to resolve verification method: %w", verr)
	}
	// CID 1.0 §3.3, as the Data Integrity routes check it: the method and the
	// document both belong to the DID the kid names.
	if err := verificationmethod.RequireController(doc, vm); err != nil {
		return err
	}

	kind, kok := verificationmethod.VMKeyKind(vm)
	if !kok {
		return fmt.Errorf("verification method %q has an unrecognized key type", errtext.Clip(vm.ID))
	}
	wantAlg, aerr := AlgForKeyKind(kind)
	if aerr != nil {
		return fmt.Errorf("verification method %q: %w", errtext.Clip(vm.ID), aerr)
	}

	publicKey, err := verificationmethod.ECPubFromVM(vm)
	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}

	// Cryptographic verification through jose/jws. This enforces crit
	// rejection (RFC 7515 section 4.1.11), strict base64url (RFC 4648 section 3.5),
	// UTF-8 header (RFC 7515 section 5.2 step 3), 64-byte r||s signature shape,
	// and alg-key curve match. The allowed list is restricted to the alg the
	// verification method's key requires.
	if _, _, err := jws.Verify(tokenString, publicKey, []string{wantAlg}); err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}

	// Strict-purpose check (always on): JWT VCs use proofPurpose =
	// assertionMethod, JWT VPs use authentication.
	issuedAt, ierr := jwtIssuedAt(body)
	if ierr != nil {
		return ierr
	}
	if err := StrictPurposeCheck(doc, vm, purpose, issuedAt); err != nil {
		return err
	}
	return nil
}

// jwtProofPurpose returns the proofPurpose to enforce — assertionMethod for
// credentials, authentication for presentations.
//
// The payload decides, not the header: `typ` is written by whoever signs the
// token while the parsers route on the payload's own vc/vp claim, so letting
// `typ` win would let a key granted only authentication sign a document every
// consumer then reads as a credential. A `typ` contradicting the payload is
// refused rather than ignored; when only one of the two speaks, that one
// answers.
func jwtProofPurpose(header map[string]interface{}, body map[string]interface{}) (string, error) {

	carried, cerr := purposeFromBody(body)
	if cerr != nil {
		return "", cerr
	}
	declared := purposeFromTyp(header)

	switch {
	case carried != "" && declared != "" && carried != declared:
		return "", fmt.Errorf("JWT typ %q implies proofPurpose %q but its payload is a %s",
			header["typ"], declared, documentKind(carried))
	case carried != "":
		return carried, nil
	case declared != "":
		return declared, nil
	}
	return "", fmt.Errorf("JWT has neither vc/vp claims nor vc+jwt/vp+jwt typ; cannot determine proofPurpose")
}

// purposeFromTyp reads the media types vc-jose-cose gives the two document
// kinds. Anything else — including VC 1.1's "JWT" — says nothing and yields "".
// The comparison is case-insensitive and treats a value without "/" as
// "application/" + value, per RFC 7515 section 4.1.9.
//
// This list must cover every typ the parsers accept: vc.isJOSECredentialTyp and
// vp.isJOSEPresentationTyp. A typ they route but this one does not know yields
// "", which drops the decision to the payload alone — and the payload is
// attacker-written, so a token typed as a credential can be judged as a
// presentation and have its issuer go unchecked. That is exactly how vc+sd-jwt
// got through while only the parser knew it. Teaching a parser a new media type
// means teaching this function the same one.
//
// vp+sd-jwt is absent because vp.isJOSEPresentationTyp does not accept it
// either: a presentation secured as an SD-JWT needs a key binding JWT, which
// this package does not check, so neither end claims support it.
func purposeFromTyp(header map[string]interface{}) string {
	h := jws.Header(header)
	switch {
	case h.TypIs("vc+jwt"), h.TypIs("vc+sd-jwt"):
		return "assertionMethod"
	case h.TypIs("vp+jwt"):
		return "authentication"
	}
	return ""
}

// purposeFromBody reads the kind out of the payload: the vc/vp claim of VC 1.1,
// or the type property of a vc-jose-cose payload. Carrying both claims is
// refused — the credential and the presentation parsers would each accept such
// a token as its own kind, so no single proofPurpose fits it.
func purposeFromBody(body map[string]interface{}) (string, error) {
	_, hasVC := body["vc"]
	_, hasVP := body["vp"]
	switch {
	case hasVC && hasVP:
		return "", fmt.Errorf("JWT carries both vc and vp claims; its kind is ambiguous")
	case hasVC:
		return "assertionMethod", nil
	case hasVP:
		return "authentication", nil
	}

	switch t := body["type"].(type) {
	case []interface{}:
		// Every entry has to agree. Returning the first match would let the
		// order of the array pick the purpose: ["VerifiablePresentation",
		// "VerifiableCredential"] would be judged a presentation, so the signer
		// would be taken for the holder and issuer never compared.
		found := ""
		for _, v := range t {
			str, _ := v.(string)
			p := purposeFromType(str)
			if p == "" {
				continue
			}
			if found != "" && found != p {
				return "", fmt.Errorf("JWT type names both a credential and a presentation; its kind is ambiguous")
			}
			found = p
		}
		return found, nil
	case string:
		return purposeFromType(t), nil
	}
	return "", nil
}

// purposeFromType maps one type value to the purpose its kind is signed under.
func purposeFromType(t string) string {
	switch t {
	case "VerifiableCredential":
		return "assertionMethod"
	case "VerifiablePresentation":
		return "authentication"
	}
	return ""
}

// documentKind names a purpose the way the data model does, for error text.
func documentKind(purpose string) string {
	if purpose == "assertionMethod" {
		return "credential"
	}
	return "presentation"
}

// jwtSigner returns the DID whose key signed the JWT, and refuses a token
// whose `iss` claim disagrees with the property that names the signer.
//
// A credential is signed by its issuer, a presentation by its holder. Reading
// `issuer` off a presentation would let anyone name a signer the presentation
// never had, so the two are never crossed — hence the purpose argument.
//
// vc-jose-cose puts the unsecured VC/VP in the payload itself, so `iss` may be
// absent and the property alone names the signer. When both are present they
// MUST agree: "When issuer value is a string, iss value, if present, MUST
// match issuer value" — and likewise against issuer.id when issuer is an
// object. VC 1.1 nests the document under a vc/vp claim; the same rule applies
// to the nested property.
func jwtSigner(body map[string]interface{}, purpose string) (string, error) {

	// A credential names its signer in issuer, a presentation in holder.
	field := "holder"
	if purpose == "assertionMethod" {
		field = "issuer"
	}

	// VC 1.1 keeps the document under a vc/vp claim; read the property there
	// when it exists, so a nested issuer cannot disagree with iss unnoticed.
	// Picked before reading, so presence and value come from the same map.
	doc := body
	if inner, ok := body["vc"].(map[string]interface{}); ok {
		doc = inner
	} else if inner, ok := body["vp"].(map[string]interface{}); ok {
		doc = inner
	}

	// A fourth door, opened by the gap between how this function reads the
	// property and how a consumer does. doc[field] matches one exact key, while
	// encoding/json matches a struct field case-insensitively — so "Holder" is
	// absent here and still lands in a Holder string `json:"holder"` downstream.
	// An attacker could sign with its own key, put its own DID in iss, and name
	// the victim under a key this function never looks at. EqualFold folds the
	// same way encoding/json does, including the ſ in "iſſuer".
	for k := range doc {
		if k != field && strings.EqualFold(k, field) {
			return "", fmt.Errorf("JWT carries %q, which differs from %s only by case", k, field)
		}
	}

	// Two different questions, and conflating them opened a third door to the
	// forgery the switch below exists to stop. A field that is absent leaves the
	// signer to iss, which is fine. A field that is present but holds no DID —
	// an array, an object without a string id — is a document naming a signer
	// this function cannot compare, and treating that as absent let an attacker
	// sign with its own key, put its own DID in iss, and name the victim in
	// issuer: the mismatch branch needs claimed != "" and never ran.
	raw, present := doc[field]
	claimed := didFromClaim(raw)
	if present && claimed == "" {
		return "", fmt.Errorf("JWT %s must be a string or an object with a string id, got %T",
			field, raw)
	}

	iss, _ := body["iss"].(string)
	switch {
	case iss != "" && claimed != "" && iss != claimed:
		return "", fmt.Errorf("JWT iss %.64q does not match %s %.64q", iss, field, claimed)
	case iss != "":
		return iss, nil
	case claimed != "":
		return claimed, nil
	}
	return "", fmt.Errorf("JWT names no signer: both iss and %s are absent", field)
}

// resolveKid resolves a relative kid ("#fragment") against iss, a DID with no
// fragment, by appending it.
// vc-jose-cose §4.2 requires an absolute kid when iss is absent, so a relative
// one without iss is refused before any DID is resolved. jwtSigner has already
// required iss to name the signer, so the kid cannot point into another DID's
// document. Every JWT route verifies through VerifyJWT, the VC 1.1 and vp+jwt
// ones included, so all of them read a relative kid this way.
// SignerAndKid applies the rules of VC-JOSE-COSE §4.1.2 to a token's claims
// and kid, for every route that verifies a vc-jose-cose token (JWT and COSE):
// the signer is the issuer of a credential (purpose assertionMethod) or the
// holder of a presentation, iss must match it when present, and a relative
// kid is read against iss. It returns the signer's DID and the absolute kid.
func SignerAndKid(body map[string]interface{}, purpose, kid string) (signer, absoluteKid string, err error) {
	signer, err = jwtSigner(body, purpose)
	if err != nil {
		return "", "", err
	}
	absoluteKid, err = resolveKid(kid, body)
	if err != nil {
		return "", "", err
	}
	return signer, absoluteKid, nil
}

func resolveKid(kid string, body map[string]interface{}) (string, error) {
	if !strings.HasPrefix(kid, "#") {
		return kid, nil
	}
	iss, _ := body["iss"].(string)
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

// jwtIssuedAt extracts iat (issued at) as UTC time when present, and returns
// (nil, nil) when it is absent.
//
// There is deliberately no fallback to validFrom. iat is when the token was
// signed; validFrom is when the document starts being true. The only caller is
// the soft-revocation check — "was this signed before the key was revoked" —
// and a credential may state a validFrom long after it was signed, or long
// before. Substituting one for the other answers a different question and
// answers it silently.
func jwtIssuedAt(body map[string]interface{}) (*time.Time, error) {

	sec, ok, err := jwtutil.NumericClaim(body, "iat")
	if err != nil || !ok {
		return nil, err
	}
	tm := time.Unix(sec, 0).UTC()
	return &tm, nil
}

// IssuedAtFromPayload extracts iat (issued at) as UTC time from a decoded
// payload map. Returns (nil, nil) when iat is absent. Exported for the COSE
// verification path.
func IssuedAtFromPayload(body map[string]interface{}) (*time.Time, error) {
	sec, ok, err := jwtutil.NumericClaim(body, "iat")
	if err != nil || !ok {
		return nil, err
	}
	tm := time.Unix(sec, 0).UTC()
	return &tm, nil
}

// StrictPurposeCheck mirrors the post-crypto checks used by jsonmap.VerifyProof
// for embedded ECDSA proofs. JWTs do not carry a proof.created field, so the
// timestamp check is omitted here — verifiers that need it should encode the
// signing time as `iat` and add their own enforcement.
//
// Exported for reuse by the COSE verification path, which applies the same
// revocation and purpose-relationship rules.
func StrictPurposeCheck(doc *verificationmethod.DIDDocument, vm *verificationmethod.VerificationMethodEntry, proofPurpose string, issuedAt *time.Time) error {
	if verificationmethod.IsHardRevocationReason(vm.RevocationReason) {
		return fmt.Errorf("verification method %q revoked with hard reason %q", errtext.Clip(vm.ID), errtext.Clip(vm.RevocationReason))
	}
	if vm.Revoked != nil {
		if issuedAt == nil {
			return fmt.Errorf("verification method %q was revoked at %s (missing iat for time-based revocation check)",
				errtext.Clip(vm.ID), vm.Revoked.UTC().Format(time.RFC3339))
		}
		if !issuedAt.Before(*vm.Revoked) {
			return fmt.Errorf("verification method %q was revoked at %s; iat %s is not earlier",
				errtext.Clip(vm.ID), vm.Revoked.UTC().Format(time.RFC3339), issuedAt.UTC().Format(time.RFC3339))
		}
	}

	var arr []string
	switch proofPurpose {
	case "authentication":
		arr = doc.Authentication
	case "assertionMethod":
		arr = doc.AssertionMethod
	default:
		return fmt.Errorf("unsupported proofPurpose '%s'", proofPurpose)
	}
	frag := vm.ID
	if i := len(doc.ID); len(vm.ID) > i && vm.ID[:i] == doc.ID && vm.ID[i] == '#' {
		frag = vm.ID[i:]
	}
	for _, ref := range arr {
		if ref == vm.ID || ref == frag {
			return nil
		}
	}
	return fmt.Errorf("verification method %q is not granted purpose '%s' on DID %q", errtext.Clip(vm.ID), proofPurpose, errtext.Clip(doc.ID))
}

// decodePayload reads the JWS payload as module jose does: base64url without
// padding (RFC 7515 §2) with its pad bits zero (RFC 4648 §3.5), then a JSON
// object in UTF-8 (RFC 7519 §7.2 step 10), so these claims are the bytes signed.
func decodePayload(payloadB64 string) (map[string]interface{}, error) {
	body, err := jwtutil.DecodeSegmentObject(payloadB64)
	if err != nil {
		return nil, fmt.Errorf("invalid payload: %w", err)
	}
	return body, nil
}
