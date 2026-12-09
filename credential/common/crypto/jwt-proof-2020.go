package crypto

import (
	"crypto/ecdsa"
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtbind"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// ErrJwtProofBinding is returned when an unsigned member of a document with
// a JwtProof2020 proof says something its signed JWT does not: a body member
// the JWT does not cover or contradicts, a proof.verificationMethod naming
// another key than the JWT's kid, or a proof.created other than the JWT's iat,
// else nbf. vc and vp Verify check all three; VerifyJwtProof checks only
// the body. A malformed JWT (jose.ErrMalformed, a claim of the wrong type
// included), a header this SDK does not accept or a bad signature is another
// error, as on the VC-JWT path, and so is a document whose type names neither
// a credential nor a presentation, or both, or, on vc and vp Verify, the other
// kind (jose.ErrMalformed). Use errors.Is to test.
var ErrJwtProofBinding = jwtbind.ErrBinding

// VerifyJwtProof checks the JwtProof2020 proof of req against pub, a key the
// caller has already chosen: the JWT header (jwtproof.Parse), its ES256K
// signature, and that the JWT covers the body. req's type says whether it is
// a credential or a presentation, never the JWT, which must carry the matching
// vc or vp claim: a signer choosing the kind would choose whether the body is
// compared with issuer or with holder (RFC 8725 §3.12). Which DID signed, and
// whether pub is that DID's key for the purpose, is not checked here: vc and
// vp Verify do that, through jsonmap.VerifyProof. Nor are the JWT's exp, nbf
// and aud: vc and vp Verify check those, so a caller of VerifyJwtProof alone
// checks them itself (RFC 7519 §4.1.3-§4.1.5). It is safe to call when proof
// is an array or any other non-object: it returns an error, never a panic.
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
		return false, fmt.Errorf("a JwtProof2020 proof is checked against a credential or a presentation, and the document's type names neither: %w", jose.ErrMalformed)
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
	if err := jwtbind.Bind(*req, tok.Claims, presentation); err != nil {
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
