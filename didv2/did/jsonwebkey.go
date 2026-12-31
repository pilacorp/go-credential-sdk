package did

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/jose/jwk"
)

// jsonWebKeyVMType is the type of a method that carries its key as publicKeyJwk
// (CID 1.0 §2.2.3), the type VC-JOSE-COSE §4.2 requires when the key comes from
// a controlled identifier document, such as a DID document.
const jsonWebKeyVMType = "JsonWebKey"

// JWK curve names a JsonWebKey method may carry.
const (
	jwkCurveSecp256k1 = "secp256k1"
	jwkCurveP256      = "P-256"
)

const (
	jwkKeyType = "EC"
	// coordinateLen is the byte length of x or y on both curves, and
	// coordinateChars the length of that in base64url without padding.
	coordinateLen   = 32
	coordinateChars = 43
)

// jwkAlg returns the alg of a key on crv: ES256K for secp256k1 (RFC 8812 §3.2),
// ES256 for P-256 (RFC 7518 §3.4). It returns false for any other curve.
//
// The mapping lives in jose/jwk, which the JOSE code of this SDK reads too, so
// a curve added there reaches this module as well.
func jwkAlg(crv string) (string, bool) { return jwk.AlgForCurve(crv) }

// PublicKeyJwk returns the publicKeyJwk of a JsonWebKey method for the point
// (x, y) on crv, secp256k1 or P-256, each coordinate as 43 characters of
// base64url. Its members are exactly kty, crv, alg, x and y, with alg derived
// from crv: the shape Validate accepts, so a document rebuilt from crv, x and y
// has the hash of the one published.
func PublicKeyJwk(crv, x, y string) (map[string]any, error) {
	alg, _ := jwkAlg(crv) // checkPublicJWK refuses a curve that has none
	jwk := map[string]any{"kty": jwkKeyType, "crv": crv, "alg": alg, "x": x, "y": y}
	if err := checkPublicJWK(jwk); err != nil {
		return nil, err
	}

	return jwk, nil
}

// NewSecp256k1JsonWebKeyVM builds a JsonWebKey verification method holding a
// secp256k1 key, from a "#name" fragment and the key as hex (compressed or
// uncompressed, with or without "0x"). It is the same key a secp256k1 method
// publishes as publicKeyHex, written as the JWK VC JOSE needs. The two methods
// share one state: revoking either revokes both.
func NewSecp256k1JsonWebKeyVM(did, fragment, publicKeyHex string) (VerificationMethod, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(publicKeyHex), "0x"))
	if err != nil {
		return VerificationMethod{}, fmt.Errorf("NewSecp256k1JsonWebKeyVM: decode public key hex: %w", err)
	}

	var pub *ecdsa.PublicKey
	switch len(raw) {
	case 33:
		pub, err = crypto.DecompressPubkey(raw)
	case 65:
		pub, err = crypto.UnmarshalPubkey(raw)
	default:
		return VerificationMethod{}, fmt.Errorf("NewSecp256k1JsonWebKeyVM: public key is %d bytes, want 33 or 65", len(raw))
	}
	if err != nil {
		return VerificationMethod{}, fmt.Errorf("NewSecp256k1JsonWebKeyVM: invalid secp256k1 public key: %w", err)
	}

	// RFC 7518 §6.2.1.2 and §6.2.1.3: each coordinate is the full field length,
	// so one with leading zero bytes keeps them.
	uncompressed := crypto.FromECDSAPub(pub) // 0x04 || x || y
	x, y := uncompressed[1:1+coordinateLen], uncompressed[1+coordinateLen:]
	jwk, err := PublicKeyJwk(jwkCurveSecp256k1,
		base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y))
	if err != nil {
		return VerificationMethod{}, fmt.Errorf("NewSecp256k1JsonWebKeyVM: %w", err)
	}

	return VerificationMethod{
		Id:           canonicalVMID(did, fragment),
		Type:         jsonWebKeyVMType,
		Controller:   did,
		PublicKeyJwk: jwk,
	}, nil
}

// checkPublicJWK checks that jwk has the one shape a JsonWebKey method may
// publish: the strings kty, crv, alg, x and y, nothing else.
//
// A private member would publish the private key (CID 1.0 §2.2.3 forbids it),
// so its value is not in the error. alg is a SHOULD there; it is required here,
// and kid, use and key_ops are refused, because the chain record holds only the
// point: two accepted shapes would give one key two document hashes, and the
// record could not say which was hashed.
func checkPublicJWK(jwk map[string]any) error {
	if _, ok := jwk["d"]; ok {
		return errors.New("publicKeyJwk must not carry a private key (d)")
	}

	members := make(map[string]string, 5)
	for _, name := range []string{"kty", "crv", "alg", "x", "y"} {
		v, ok := jwk[name]
		if !ok {
			return fmt.Errorf("publicKeyJwk has no %s: want exactly kty, crv, alg, x, y", name)
		}
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("publicKeyJwk %s must be a string", name)
		}
		members[name] = s
	}
	if len(jwk) != len(members) {
		return errors.New("publicKeyJwk has a member that is not allowed: want exactly kty, crv, alg, x, y")
	}

	if want, ok := jwkAlg(members["crv"]); ok && members["alg"] != want {
		return fmt.Errorf("publicKeyJwk alg %s does not match crv %s: want %s",
			errtext.Quote(members["alg"]), members["crv"], want)
	}

	_, err := jwkPoint(members["kty"], members["crv"], members["x"], members["y"])

	return err
}

// jwkPoint reads the point of an EC JWK on one of the two curves this package
// publishes.
func jwkPoint(kty, crv, x, y string) (keyID, error) {
	if kty != jwkKeyType {
		return keyID{}, fmt.Errorf("publicKeyJwk kty %s is not supported: want %s", errtext.Quote(kty), jwkKeyType)
	}

	var point func([]byte) (keyID, bool)
	switch crv {
	case jwkCurveSecp256k1:
		point = secp256k1Point
	case jwkCurveP256:
		point = p256Point
	default:
		return keyID{}, fmt.Errorf("publicKeyJwk crv %s is not supported: want %s or %s",
			errtext.Quote(crv), jwkCurveSecp256k1, jwkCurveP256)
	}

	uncompressed := make([]byte, 0, 1+2*coordinateLen)
	uncompressed = append(uncompressed, 0x04)
	for _, c := range []struct{ name, text string }{{"x", x}, {"y", y}} {
		b, err := decodeCoordinate(c.text)
		if err != nil {
			return keyID{}, fmt.Errorf("publicKeyJwk %s: %w", c.name, err)
		}
		uncompressed = append(uncompressed, b...)
	}

	k, ok := point(uncompressed)
	if !ok {
		return keyID{}, fmt.Errorf("publicKeyJwk x and y are not a point on %s", crv)
	}

	return k, nil
}

// decodeCoordinate reads a coordinate of exactly 32 bytes, so each has one
// spelling. encoding/base64 skips CR and LF, which RFC 7515 §2 does not allow:
// 43 characters that hold one decode to fewer than 32 bytes. Strict refuses
// non-zero trailing bits (RFC 4648 §3.5).
func decodeCoordinate(s string) ([]byte, error) {
	if len(s) != coordinateChars {
		return nil, fmt.Errorf("%d characters, want the %d of 32 bytes in base64url without padding", len(s), coordinateChars)
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("not base64url without padding: %w", err)
	}
	if len(b) != coordinateLen {
		return nil, errors.New("not base64url: it holds a line break")
	}

	return b, nil
}
