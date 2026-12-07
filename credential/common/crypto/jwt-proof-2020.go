package crypto

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/pilacorp/go-credential-sdk/credential/internal/didjwtvc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// ErrJwtProofBinding is returned when an unsigned member of a document with
// a JwtProof2020 proof says something its signed JWT does not: a body member
// the JWT does not cover or contradicts, a proof.verificationMethod naming
// another key than the JWT's kid, or a proof.created other than the JWT's iat,
// else nbf. A malformed JWT, a header this SDK does not accept or a bad
// signature is a plain error, as on the VC-JWT path. Use errors.Is to test.
var ErrJwtProofBinding = errors.New("JwtProof2020 body binding failed")

// VerifyJwtProof checks the JwtProof2020 proof of req against pub, a key the
// caller has already chosen: the JWT header (jwtproof.Parse), its ES256K
// signature, and that the JWT covers the body. req's type says whether it is
// a credential or a presentation, never the JWT, which must carry the matching
// vc or vp claim: a signer choosing the kind would choose whether the body is
// compared with issuer or with holder (RFC 8725 §3.12). Which DID signed, and
// whether pub is that DID's key for the purpose, is not checked here: vc and
// vp Verify do that, through jsonmap.VerifyProof. It is safe to call when
// proof is an array or any other non-object: it returns an error, never a
// panic.
func VerifyJwtProof(req *map[string]interface{}, pub *ecdsa.PublicKey) (bool, error) {
	if req == nil {
		return false, fmt.Errorf("credential is nil")
	}
	jwtToken, err := extractJwtFromProof(*req)
	if err != nil {
		return false, err
	}
	if pub == nil {
		return false, fmt.Errorf("public key is nil")
	}
	credential, presentation, err := vcdm.TypeKind((*req)["type"])
	if err != nil {
		return false, fmt.Errorf("document %w", err)
	}
	if !credential && !presentation {
		return false, errors.New("a JwtProof2020 proof is checked against a credential or a presentation, and the document's type names neither")
	}
	tok, err := jwtproof.Parse(jwtToken)
	if err != nil {
		return false, err
	}
	// The point check names the SDK's sentinel before jose/jws sees the key.
	if !eckey.IsPoint(pub) {
		return false, fmt.Errorf("verification method key: %w", eckey.ErrNotPoint)
	}
	if err := tok.Verify(pub); err != nil {
		return false, err
	}
	if _, _, err := jwtutil.KindClaims(tok.Claims); err != nil {
		return false, fmt.Errorf("JWT %w", err)
	}
	if err := BindJwtProof(*req, tok.Claims, presentation); err != nil {
		return false, err
	}
	return true, nil
}

// extractJwtFromProof safely extracts the JWT string from the proof field.
// Returns an error (never panics) if the proof is not a JSON object or has no
// jwt field.
func extractJwtFromProof(body map[string]interface{}) (string, error) {
	raw, ok := body["proof"]
	if !ok || raw == nil {
		return "", fmt.Errorf("JWT token is missing")
	}
	proofMap, ok := raw.(map[string]interface{})
	if !ok {
		return "", fmt.Errorf("JWT token is missing")
	}
	jwt, ok := proofMap["jwt"].(string)
	if !ok || jwt == "" {
		return "", fmt.Errorf("JWT token is missing")
	}
	return jwt, nil
}

// BindJwtProof checks that the JWT payload claims, already decoded and
// signature-checked by the caller, cover body, the document the proof is
// attached to (its proof member is ignored): every member of body is in the
// vc or vp claim or moved to the registered claim VCDM 1.1 §6.3.1 names
// (jwt-proof-2020-mapping.go), or body is what did-jwt-vc decodes from the
// JWT (jwt-proof-2020-didjwtvc.go). presentation selects the vp claim and the
// presentation moves; the caller takes it from the signed payload or its
// entry point, never from body. A failure wraps ErrJwtProofBinding.
func BindJwtProof(body, claims map[string]interface{}, presentation bool) error {
	claimKey := "vc"
	if presentation {
		claimKey = "vp"
	}
	raw, ok := claims[claimKey]
	if !ok {
		return bindingErr(fmt.Sprintf("JWT payload has no %s claim", claimKey))
	}
	container, ok := raw.(map[string]interface{})
	if !ok {
		return bindingErr(fmt.Sprintf("JWT %s claim is not a JSON object", claimKey))
	}

	// The body is the VCDM 1.1 §6.3.1 mapping form, or what did-jwt-vc
	// decodes from this JWT; the second is tried only when the first fails,
	// so the common mapped body pays nothing for it.
	var decoded *didjwtvc.Decoded
	if err := checkMappedBody(body, container, claims, presentation); err != nil {
		d, matched := didJwtVcForm(claims, body, presentation)
		if !matched {
			return fmt.Errorf("body does not match the JWT at %v, nor the object did-jwt-vc decodes from it: %w", err, ErrJwtProofBinding)
		}
		decoded = &d
	}
	// Either way the body may show a member whose value has a second signed
	// copy: a registered claim, or a member of the vc or vp claim the decoder
	// left nested or overrode. Those must say the same as the body. A member
	// of the payload's own credentialSubject that vc.credentialSubject
	// overrides is dropped by did-jwt-vc and not compared here.
	if err := checkRegisteredClaims(claims, body, movesFor(presentation)); err != nil {
		return err
	}
	if decoded != nil {
		if err := checkNestedMembers(*decoded); err != nil {
			return err
		}
	}
	return nil
}

// jsonDeepEqual compares two values by normalizing them through a JSON
// round-trip and then using reflect.DeepEqual. This ensures that values
// parsed from different JSON sources compare correctly regardless of
// concrete Go types (e.g. CredentialData vs map[string]interface{}).
func jsonDeepEqual(a, b interface{}) bool {
	aj, err := json.Marshal(a)
	if err != nil {
		return false
	}
	bj, err := json.Marshal(b)
	if err != nil {
		return false
	}
	var av, bv interface{}
	if err := json.Unmarshal(aj, &av); err != nil {
		return false
	}
	if err := json.Unmarshal(bj, &bv); err != nil {
		return false
	}
	return reflect.DeepEqual(av, bv)
}

func bindingErr(msg string) error {
	return fmt.Errorf("%s: %w", msg, ErrJwtProofBinding)
}

// memberErr names the body member at which the mapping check failed;
// BindJwtProof wraps it once both forms have failed.
func memberErr(key string) error {
	return fmt.Errorf("member %q", errtext.Clip(key))
}
