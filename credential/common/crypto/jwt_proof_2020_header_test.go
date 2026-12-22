package crypto

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// signJWTWithHeader signs payload under header, with a 64-byte r||s signature
// (RFC 8812 §3.2) or the 65-byte go-ethereum form with its recovery id.
func signJWTWithHeader(t *testing.T, header interface{}, payload map[string]interface{}, recoverable bool) string {
	t.Helper()
	priv, err := ethcrypto.HexToECDSA(testSecp256k1PrivHex)
	if err != nil {
		t.Fatal(err)
	}
	hdr, _ := json.Marshal(header)
	body, _ := json.Marshal(payload)
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(input))
	sig, err := ethcrypto.Sign(digest[:], priv)
	if err != nil {
		t.Fatal(err)
	}
	if !recoverable {
		sig = sig[:64]
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// VCDM 1.1 §6.3.1: "alg MUST be set for digital signatures"; "typ, if
// present, MUST be set to JWT" (a media type, RFC 7515 §4.1.9). RFC 8812
// §3.3: ES256K is the one JOSE alg for secp256k1, so ES256K-R is refused, and
// §3.2 makes the signature the 64-byte R||S. RFC 7515 §4.1.11: a crit
// this verifier does not understand makes the JWS invalid. RFC 7519 §5.2: cty
// "JWT" marks a nested JWT, which a JwtProof2020 proof does not carry.
func TestVerifyJwtProof_Header(t *testing.T) {
	priv, err := ethcrypto.HexToECDSA(testSecp256k1PrivHex)
	if err != nil {
		t.Fatal(err)
	}
	body := credentialBody()
	payload := sdkPayload(body)
	cases := []struct {
		name        string
		header      interface{}
		recoverable bool
		wantErr     string
	}{
		{"ES256K, 64-byte signature", map[string]interface{}{"typ": "JWT", "alg": "ES256K"}, false, ""},
		{"ES256K, 65-byte go-ethereum signature", map[string]interface{}{"typ": "JWT", "alg": "ES256K"}, true, "64-byte"},
		{"ES256K-R, 65-byte signature", map[string]interface{}{"typ": "JWT", "alg": "ES256K-R"}, true, "alg"},
		{"ES256K-R, 64-byte signature", map[string]interface{}{"typ": "JWT", "alg": "ES256K-R"}, false, "alg"},
		{"no typ", map[string]interface{}{"alg": "ES256K"}, false, ""},
		{"typ in lowercase", map[string]interface{}{"typ": "jwt", "alg": "ES256K"}, false, ""},
		{"no alg", map[string]interface{}{"typ": "JWT"}, false, "alg"},
		{"alg none", map[string]interface{}{"typ": "JWT", "alg": "none"}, false, "alg"},
		{"alg HS256", map[string]interface{}{"typ": "JWT", "alg": "HS256"}, false, "alg"},
		{"alg ES256", map[string]interface{}{"typ": "JWT", "alg": "ES256"}, false, "alg"},
		{"typ application/jwt", map[string]interface{}{"typ": "application/jwt", "alg": "ES256K"}, false, ""},
		{"typ JOSE", map[string]interface{}{"typ": "JOSE", "alg": "ES256K"}, false, "typ"},
		{"cty JWT", map[string]interface{}{"typ": "JWT", "alg": "ES256K", "cty": "JWT"}, false, "cty"},
		{"cty jwt in lowercase", map[string]interface{}{"typ": "JWT", "alg": "ES256K", "cty": "jwt"}, false, "cty"},
		{"cty not a string", map[string]interface{}{"typ": "JWT", "alg": "ES256K", "cty": 1}, false, "cty must be a string"},
		{"cty null", map[string]interface{}{"typ": "JWT", "alg": "ES256K", "cty": nil}, false, "cty must be a string"},
		{"cty of another type", map[string]interface{}{"typ": "JWT", "alg": "ES256K", "cty": "json"}, false, ""},
		{"kid not a string", map[string]interface{}{"typ": "JWT", "alg": "ES256K", "kid": 1}, false, "kid"},
		{"crit lists an extension", map[string]interface{}{"typ": "JWT", "alg": "ES256K", "crit": []interface{}{"b64"}, "b64": false}, false, "crit"},
		{"crit empty", map[string]interface{}{"typ": "JWT", "alg": "ES256K", "crit": []interface{}{}}, false, "crit"},
		{"typ not a string", map[string]interface{}{"typ": 1, "alg": "ES256K"}, false, "typ"},
		{"header not an object", []interface{}{"ES256K"}, false, "header"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := verifyToken(body, signJWTWithHeader(t, c.header, payload, c.recoverable), &priv.PublicKey)
			if c.wantErr == "" && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Fatalf("err = %v, want one naming %q", err, c.wantErr)
			}
			// The header refusals carry jose's sentinels.
			if c.wantErr == "alg" && c.name != "no alg" && !errors.Is(err, jose.ErrUnsupportedAlg) {
				t.Fatalf("err = %v, want one wrapping jose.ErrUnsupportedAlg", err)
			}
			if (c.wantErr == "cty" || c.name == "typ JOSE") && !errors.Is(err, jws.ErrUnsupportedHeader) {
				t.Fatalf("err = %v, want one wrapping jws.ErrUnsupportedHeader", err)
			}
		})
	}
}

// The JwtProof2020 signature has one base64url spelling: unused bits set in
// its last character are refused, as for the header and payload.
func TestJwtProofSignatureOneSpelling(t *testing.T) {
	priv, err := ethcrypto.HexToECDSA(testSecp256k1PrivHex)
	if err != nil {
		t.Fatal(err)
	}
	body := credentialBody()
	token := signJWTWithHeader(t, map[string]interface{}{"typ": "JWT", "alg": "ES256K"}, sdkPayload(body), false)
	if err := verifyToken(body, token, &priv.PublicKey); err != nil {
		t.Fatalf("canonical: %v", err)
	}
	// 64 bytes are 86 base64url characters; the last carries 2 bits and 4
	// unused ones. Setting the low unused bit gives a second spelling of the
	// same bytes, which a lenient decoder would accept.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, token[len(token)-1])
	alias := token[:len(token)-1] + string(alphabet[last|1])
	if err := verifyToken(body, alias, &priv.PublicKey); err == nil {
		t.Fatal("accepted a signature with unused bits set")
	}
}

// The JwtProof2020 header is bounded as jose/jws bounds a JOSE header, before
// it is decoded.
func TestJwtProofHeaderSizeBounded(t *testing.T) {
	big := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256K","x":"` + strings.Repeat("a", 70<<10) + `"}`))
	priv, err := ethcrypto.HexToECDSA(testSecp256k1PrivHex)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyToken(credentialBody(), big+".p.s", &priv.PublicKey); err == nil || !strings.Contains(err.Error(), "header is over") {
		t.Fatalf("err = %v, want a 70 KiB header refused", err)
	}
}

// RFC 8725 §3.12: a JWT is one kind of token, so a payload carrying both a vc
// and a vp claim is refused; a nil key is refused before the token is read.
func TestVerifyJwtProof_RefusesAmbiguousKindAndNilKey(t *testing.T) {
	priv, err := ethcrypto.HexToECDSA(testSecp256k1PrivHex)
	if err != nil {
		t.Fatal(err)
	}
	body := credentialBody()
	payload := sdkPayload(body)
	payload["vp"] = map[string]interface{}{"type": []interface{}{"VerifiablePresentation"}}
	token := signJWTWithHeader(t, map[string]interface{}{"typ": "JWT", "alg": "ES256K"}, payload, false)
	if err := verifyToken(body, token, &priv.PublicKey); err == nil || !strings.Contains(err.Error(), "both vc and vp") ||
		!errors.Is(err, ErrJwtProofBinding) || !errors.Is(err, jose.ErrMalformed) {
		t.Fatalf("err = %v, want both claims refused", err)
	}
	if err := verifyToken(body, signJWTWithHeader(t, map[string]interface{}{"alg": "ES256K"}, sdkPayload(body), false), nil); err == nil || !strings.Contains(err.Error(), "public key is nil") {
		t.Fatalf("err = %v, want the nil key named", err)
	}
}

// The body's type, never the JWT, says which kind is checked (RFC 8725
// §3.12): a credential signed under a vp claim, or a presentation signed under
// a vc claim, is refused although the claim holds the body unchanged.
func TestVerifyJwtProof_KindFromBodyType(t *testing.T) {
	priv, err := ethcrypto.HexToECDSA(testSecp256k1PrivHex)
	if err != nil {
		t.Fatal(err)
	}
	cred := credentialBody()
	pres := map[string]interface{}{
		"@context": []interface{}{"https://www.w3.org/2018/credentials/v1"},
		"type":     []interface{}{"VerifiablePresentation"},
		"holder":   "did:example:issuer",
	}
	cases := []struct {
		name    string
		body    map[string]interface{}
		payload map[string]interface{}
	}{
		{"credential under a vp claim", cred, map[string]interface{}{"vp": cred}},
		{"presentation under a vc claim", pres, map[string]interface{}{"vc": pres}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			token := signJWTWithHeader(t, map[string]interface{}{"alg": "ES256K"}, c.payload, false)
			if err := verifyToken(c.body, token, &priv.PublicKey); !errors.Is(err, ErrJwtProofBinding) {
				t.Fatalf("err = %v, want one wrapping ErrJwtProofBinding", err)
			}
		})
	}
}

// VCDM 1.1 §4.3 defines type as a set of strings. A Go caller that builds the
// body map itself may hold that set as []string; it names a credential as
// much as []interface{} does, so the proof verifies.
func TestVerifyJwtProof_TypeAsGoStringSlice(t *testing.T) {
	priv, err := ethcrypto.HexToECDSA(testSecp256k1PrivHex)
	if err != nil {
		t.Fatal(err)
	}
	token := signJWTWithHeader(t, map[string]interface{}{"typ": "JWT", "alg": "ES256K"}, sdkPayload(credentialBody()), false)
	body := credentialBody()
	body["type"] = []string{"VerifiableCredential"}
	if err := verifyToken(body, token, &priv.PublicKey); err != nil {
		t.Fatalf("VerifyJwtProof: %v", err)
	}
}

// A claim the proof is read by that has the wrong type is malformed input, as
// on the VC 1.1 JWT route, and not a body that disagrees with its JWT: VCDM
// 1.1 §6.3.1 makes vc a JSON object, RFC 7519 §4.1.2 and §4.1.7 make sub and
// jti strings.
func TestVerifyJwtProof_ClaimOfWrongTypeIsMalformed(t *testing.T) {
	priv, err := ethcrypto.HexToECDSA(testSecp256k1PrivHex)
	if err != nil {
		t.Fatal(err)
	}
	body := credentialBody()
	if err := verifyToken(body, signJWTWithHeader(t, map[string]interface{}{"alg": "ES256K"}, sdkPayload(body), false), &priv.PublicKey); err != nil {
		t.Fatalf("well-formed token: %v", err)
	}
	for name, claim := range map[string]map[string]interface{}{
		"vc null":   {"vc": nil},
		"vc number": {"vc": 5},
		"jti":       {"jti": 5},
		"sub":       {"sub": 5},
	} {
		t.Run(name, func(t *testing.T) {
			payload := sdkPayload(body)
			for k, v := range claim {
				payload[k] = v
			}
			err := verifyToken(body, signJWTWithHeader(t, map[string]interface{}{"alg": "ES256K"}, payload, false), &priv.PublicKey)
			if !errors.Is(err, jose.ErrMalformed) || errors.Is(err, ErrJwtProofBinding) {
				t.Fatalf("err = %v, want jose.ErrMalformed and not ErrJwtProofBinding", err)
			}
		})
	}
}

// An issuer under the vc claim that is not a non-empty string or an object
// whose id is a non-empty string (jwtutil.Party) is a malformed JWT, the same
// error whichever route reads it first, even where the body carries the same
// value.
func TestVerifyJwtProof_IssuerOfWrongShapeIsMalformed(t *testing.T) {
	priv, err := ethcrypto.HexToECDSA(testSecp256k1PrivHex)
	if err != nil {
		t.Fatal(err)
	}
	for name, issuer := range map[string]interface{}{
		"number":            5,
		"empty string":      "",
		"array":             []interface{}{"did:example:issuer"},
		"object with no id": map[string]interface{}{"name": "Acme"},
		"object id number":  map[string]interface{}{"id": 5},
	} {
		t.Run(name, func(t *testing.T) {
			body := credentialBody()
			body["issuer"] = issuer
			payload := sdkPayload(body)
			delete(payload, "iss")
			if name == "object with no id" {
				payload["iss"] = "did:example:issuer"
			}
			err := verifyToken(body, signJWTWithHeader(t, map[string]interface{}{"alg": "ES256K"}, payload, false), &priv.PublicKey)
			if !errors.Is(err, jose.ErrMalformed) || errors.Is(err, ErrJwtProofBinding) {
				t.Fatalf("err = %v, want jose.ErrMalformed and not ErrJwtProofBinding", err)
			}
		})
	}
}
