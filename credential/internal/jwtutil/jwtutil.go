// Package jwtutil holds the JWT helpers that credential/vc, credential/vp and
// credential/common/jwt all need.
//
// It lives under internal/ deliberately. These are not API: nothing outside this
// module calls them, and anything exported from credential/common/jwt has to
// keep working forever once a version is tagged. Keeping them here means the
// three packages can share one copy without that promise.
package jwtutil

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	"github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// SetIssuedAt records when the signing input was fixed — which is when the
// credential or presentation was built, not when it was signed. The two are the
// same moment for AddProofByProvider and can be far apart for AddCustomProof,
// where an HSM or an approval step signs later; a signature attached then does
// not move iat, because moving it would change the bytes the signature covers.
//
// A verifier does not judge the signing key by it: a key is judged at the time
// of verifying (CID 1.0 §5.5.1). VC-JOSE-COSE §3.1.3 (non-normative) says iat
// and exp describe the signature, not the credential, and are "different from
// the validFrom and validUntil properties" — so nothing here is derived from
// the validity period. exp is left out because the SDK has no signature expiry
// policy to state, and nbf because §3.1.3 calls its use NOT RECOMMENDED. A
// VC 1.1 JWT, which that document does not cover, takes its nbf and exp from
// the validity period (VCDM 1.1 §6.3.1) and only its iat from here.
func SetIssuedAt(payload map[string]interface{}, builtAt time.Time) {
	payload["iat"] = builtAt.Unix()
}

// CheckTimeClaims enforces RFC 7519 §4.1.4–4.1.5: a JWT "MUST NOT be accepted
// for processing" on or after exp, nor before nbf. Issuers on other
// implementations set them even though this SDK does not, and the RFC binds on
// what the token says rather than on who wrote it.
//
// leeway widens both bounds to absorb clock skew between issuer and verifier,
// as RFC 7519 allows ("some small leeway, usually no more than a few minutes").
// Zero keeps the exact comparison. Both are compared with their fraction; a
// value that is not a number, null included, is refused.
func CheckTimeClaims(payload map[string]interface{}, leeway time.Duration) error {
	return checkTimeClaimsAt(payload, time.Now(), leeway)
}

// checkTimeClaimsAt is CheckTimeClaims at the time now, by jose/jwt.CheckExpNbf:
// the fraction RFC 7519 §2 allows is compared as the float64 it is read
// through holds it, a value that is not a number, null included, is refused,
// and an expired or not yet valid token wraps jwt.ErrExpired or
// jwt.ErrNotYetValid.
func checkTimeClaimsAt(payload map[string]interface{}, now time.Time, leeway time.Duration) error {
	if err := jwt.CheckExpNbf(payload, now, leeway); err != nil {
		return fmt.Errorf("signature validity: %w", err)
	}
	return nil
}

// CheckAudience enforces RFC 7519 §4.1.3 by jose/jwt.CheckAud: a present aud
// must list audience, the verifier's identity, and with none given it lists
// nothing. required refuses an absent aud as well: the verifier asked for the
// binding RFC 8725 §3.9 describes. Refusals wrap jwt.ErrAudience, and an aud
// that is not a string or an array of strings wraps jose.ErrMalformed.
func CheckAudience(claims map[string]interface{}, audience string, required bool) error {
	if _, ok := claims["aud"]; !ok && required {
		return fmt.Errorf("%w: the token has no aud, and the verifier requires one naming it", jwt.ErrAudience)
	}
	return jwt.CheckAud(claims, audience)
}

// CheckExpectedAudience is CheckAudience with aud optional, for the readers
// whose WithExpectedAudience option gives audience: vc and credentialstatus.
// A refusal also names the aud the token carries and what it was compared
// with, so the reader sees which side to change.
func CheckExpectedAudience(claims map[string]interface{}, audience string) error {
	err := CheckAudience(claims, audience, false)
	switch {
	case err == nil || !errors.Is(err, jwt.ErrAudience):
		return err
	case audience == "":
		return fmt.Errorf("aud %s names a verifier, and WithExpectedAudience names none: %w", AudText(claims), err)
	default:
		return fmt.Errorf("aud %s does not list %s, the verifier WithExpectedAudience names: %w",
			AudText(claims), strconv.Quote(errtext.Clip(audience)), err)
	}
}

// AudText is the aud claim for an error message, or "(absent)". It is called
// only on a well-formed aud, a string or an array of strings. Each string is
// clipped before it is quoted, an array stops once the text passes
// errtext.MaxValue, and the quoted text is clipped again, since quoting can
// turn one byte into four. A large aud costs no more than that bound.
func AudText(claims map[string]interface{}) string {
	aud, ok := claims["aud"]
	if !ok {
		return "(absent)"
	}
	if s, ok := aud.(string); ok {
		return errtext.Clip(strconv.Quote(errtext.Clip(s)))
	}
	list, _ := aud.([]interface{})
	var b strings.Builder
	b.WriteByte('[')
	for i, el := range list {
		if b.Len() > errtext.MaxValue {
			break
		}
		if i > 0 {
			b.WriteByte(' ')
		}
		s, _ := el.(string)
		b.WriteString(strconv.Quote(errtext.Clip(s)))
	}
	b.WriteByte(']')
	return errtext.Clip(b.String())
}

// Iss is the iss claim of a JWT or CWT claim set, "" when absent. RFC 7519
// §4.1.1 makes iss a StringOrURI, VC-JOSE-COSE §4.1.2 has it match issuer,
// and VCDM 1.1 §6.3.1 maps it to the issuer or the holder, so a present iss
// that is not a non-empty string (a number, null, an array, an object, "")
// names no one: it wraps jose.ErrMalformed and is never read as absent. Only
// the type is checked, not the URI syntax StringOrURI asks of a value with a
// colon.
func Iss(claims map[string]interface{}) (string, error) {
	raw, present := claims["iss"]
	if !present {
		return "", nil
	}
	iss, ok := raw.(string)
	if !ok || iss == "" {
		return "", fmt.Errorf("iss must be a non-empty string, got %s: %w", errtext.Value(raw), jose.ErrMalformed)
	}
	return iss, nil
}

// Party is the DID an issuer or holder member names: a non-empty string, or
// an object whose id is a non-empty string. Any other value names no one and
// wraps jose.ErrMalformed, as Iss does for iss. That is the shape VCDM 1.1
// §4.5 and 2.0 §4.7 give an issuer and VCDM 2.0 §4.13 a holder; VCDM 1.1
// §4.10 only expects a holder to be a URI, and the SDK applies the 2.0 shape
// to 1.1 presentations too. Only the shape is checked, not URI or URL syntax
// (VCDM 1.1 §4.5 and §4.2; 2.0 §4.7, §4.13 and §4.4). name is the member's
// name, for the error.
func Party(name string, v interface{}) (string, error) {
	id := v
	if obj, isObject := v.(map[string]interface{}); isObject {
		id = obj["id"]
	}
	if s, ok := id.(string); ok && s != "" {
		return s, nil
	}
	return "", fmt.Errorf("%s must be a non-empty string or an object whose id is a non-empty string, got %s: %w",
		name, errtext.Value(v), jose.ErrMalformed)
}

// CheckClaimTypes settles the type of the claims a JWT is bound and checked
// by: iss (see Iss), the NumericDates exp, nbf and iat (RFC 7519 §2,
// §4.1.4-§4.1.6), the strings sub and jti (RFC 7519 §4.1.2, §4.1.7), the
// JSON objects vc and vp (VCDM 1.1 §6.3.1), and the issuer under vc and the
// holder under vp (see Party). A present claim of the wrong type wraps
// jose.ErrMalformed, so a reader that runs before the claim's own check never
// reports it as something else.
func CheckClaimTypes(claims map[string]interface{}) error {
	if _, err := Iss(claims); err != nil {
		return err
	}
	for _, name := range []string{"exp", "nbf", "iat"} {
		if _, _, err := NumericClaim(claims, name); err != nil {
			return err
		}
	}
	for _, name := range []string{"sub", "jti"} {
		if raw, ok := claims[name]; ok {
			if _, isString := raw.(string); !isString {
				return fmt.Errorf("%s must be a string, got %s: %w", name, errtext.Value(raw), jose.ErrMalformed)
			}
		}
	}
	for _, c := range [...]struct{ name, party string }{{"vc", "issuer"}, {"vp", "holder"}} {
		name, party := c.name, c.party
		raw, ok := claims[name]
		if !ok {
			continue
		}
		doc, isObject := raw.(map[string]interface{})
		if !isObject {
			return fmt.Errorf("%s claim must be a JSON object, got %s: %w", name, errtext.Value(raw), jose.ErrMalformed)
		}
		if v, present := doc[party]; present {
			if _, err := Party(name+"."+party, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// CheckVC11Header enforces the header rules of a VC 1.1 JWT, a JwtProof2020
// JWT included. VC Data Model 1.1 (W3C REC 2022-03-03) §6.3.1: "typ, if
// present, MUST be set to JWT", compared as a media type (RFC 7515 §4.1.9), so
// "jwt" and "application/jwt" name the same type. cty "JWT" marks a nested JWT
// (RFC 7519 §5.2), which neither carries, and cty and kid, when present, are
// strings. Another typ or a nested JWT wraps jws.ErrUnsupportedHeader, a cty
// or kid that is not a string jose.ErrMalformed.
func CheckVC11Header(header map[string]interface{}) error {
	if err := checkVC11Typ(header); err != nil {
		return err
	}
	if err := CheckCty(header); err != nil {
		return err
	}
	if kid, present := header["kid"]; present {
		if _, ok := kid.(string); !ok {
			return fmt.Errorf("JWT header kid must be a string: %w", jose.ErrMalformed)
		}
	}
	return nil
}

// CheckCty refuses a header whose cty says the payload is itself a JWT, which
// no credential or presentation token carries: "JWT" (RFC 7519 §5.2, §7.2 step
// 8), compared as a media type, wraps jws.ErrUnsupportedHeader, and a cty that
// is not a string jose.ErrMalformed. Any other value passes: VC-JOSE-COSE §3
// asks the issuer for "vc" or "vp" with a SHOULD.
func CheckCty(header map[string]interface{}) error {
	cty, present := header["cty"]
	if !present {
		return nil
	}
	s, ok := cty.(string)
	if !ok {
		return fmt.Errorf("JWT header cty must be a string: %w", jose.ErrMalformed)
	}
	if (jws.Header{"typ": s}).TypIs("JWT") {
		return fmt.Errorf("JWT header cty must not be JWT: a nested JWT is not a JWT credential or presentation: %w", jws.ErrUnsupportedHeader)
	}
	return nil
}

func checkVC11Typ(header map[string]interface{}) error {
	typ, present := header["typ"]
	if !present {
		return nil
	}
	s, ok := typ.(string)
	if !ok || !(jws.Header{"typ": s}).TypIs("JWT") {
		// VCDM 1.1 §6.3.1: a VC 1.1 JWT carries typ JWT or none.
		return fmt.Errorf("JWT header typ %s is not JWT: a JWT credential or presentation carries typ JWT or none: %w",
			errtext.Value(typ), jws.ErrUnsupportedHeader)
	}
	return nil
}

// NumericClaim reads a NumericDate claim as NumericDate does; ok is false
// when it is absent. A present value NumericDate refuses, null included,
// wraps jose.ErrMalformed.
func NumericClaim(payload map[string]interface{}, name string) (int64, bool, error) {
	t, ok, err := DateClaim(payload, name)
	if err != nil || !ok {
		return 0, false, err
	}
	return t.Unix(), true, nil
}

// DateClaim reads a NumericDate claim by jose/jwt's rule, with its fraction of
// a second as the float64 it is read through holds it (about 0.25 µs at
// present-day dates), for a claim compared with another instant rather than
// with a whole second; ok is false when it is absent. It refuses what
// NumericClaim refuses, with the same error.
func DateClaim(payload map[string]interface{}, name string) (time.Time, bool, error) {
	t, ok, err := jwt.DateClaim(payload, name)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("invalid %w", err)
	}
	return t, ok, nil
}

// NumericDate reads one NumericDate value (RFC 7519 §2) by jose/jwt's rule,
// the one exp and nbf are checked by, so a value is read or refused the same
// way wherever the SDK reads it. jose/jwt reads the value as a float64 (about
// 0.25 µs at present-day dates); the result is the second that value falls
// in, so -1.5 is second -2, and a value within half that precision of the
// next second reads as the next second. A value jose/jwt refuses wraps
// jose.ErrMalformed.
func NumericDate(raw interface{}) (int64, error) {
	t, err := jwt.NumericDate(raw)
	if err != nil {
		return 0, err
	}
	return t.Unix(), nil
}

// TrimRecoveryByte drops go-ethereum's trailing recovery id, so a 65-byte
// secp256k1 signature becomes the 64-byte r||s a JWS carries.
func TrimRecoveryByte(signature []byte) []byte {
	if len(signature) == 65 {
		return signature[:64]
	}

	return signature
}

// KindClaims reports whether a JWT payload carries the vc claim and the vp
// claim of VC Data Model 1.1 §6.3.1. A payload with both is refused: a
// credential parser and a presentation parser would each accept it as its
// own kind (RFC 8725 §3.12). The refusal wraps jose.ErrMalformed, and the
// caller prefixes it with what it read.
func KindClaims(claims map[string]interface{}) (vc, vp bool, err error) {
	_, vc = claims["vc"]
	_, vp = claims["vp"]
	if vc && vp {
		return false, false, fmt.Errorf("carries both vc and vp claims; its kind is ambiguous: %w", jose.ErrMalformed)
	}
	return vc, vp, nil
}

// DecodePayload decodes the payload of a compact JWT without checking its
// signature. The caller verifies the signature, or reads only claims whose
// worth does not depend on it.
func DecodePayload(token string) (map[string]interface{}, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid JWT format: %w", jose.ErrMalformed)
	}
	payloadBytes, err := jose.DecodeSegment(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode JWT payload: %w", err)
	}
	claims, err := DecodeJSONObject(payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse JWT payload: %w", err)
	}
	return claims, nil
}

// PlaceholderSignature has the encoded length of the 64-byte r||s signature
// every SDK signing path attaches, so a builder can parse its finished token
// back before anything is signed.
func PlaceholderSignature() string {
	return strings.Repeat("A", 86)
}

// EncodeSegment marshals v as a JWS header or payload segment, and refuses
// one DecodeSegmentObject would refuse (nesting over jose.MaxJSONDepth), so
// the SDK never signs what it cannot parse back.
func EncodeSegment(v interface{}) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	if _, err := DecodeJSONObject(b); err != nil {
		return "", fmt.Errorf("the SDK could not parse it back: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SetPayloadClaims returns signingInput with claims set in its payload, the
// header untouched. It edits the payload the signing input already holds, not
// a copy kept beside it, so the bytes signed are those bytes plus claims even
// when the caller changed its own copy since. Numbers stay as written: the
// payload is read with jose.DecodeJSONObject, which keeps them as json.Number,
// so an integer over 2^53 keeps its digits.
func SetPayloadClaims(signingInput string, claims map[string]interface{}) (string, error) {
	header, payloadSeg, ok := strings.Cut(signingInput, ".")
	if !ok {
		return "", fmt.Errorf("%w: signing input has no payload segment", jose.ErrMalformed)
	}
	raw, err := jose.DecodeSegment(payloadSeg)
	if err != nil {
		return "", err
	}
	payload, err := jose.DecodeJSONObject(raw)
	if err != nil {
		return "", err
	}
	for k, v := range claims {
		payload[k] = v
	}
	seg, err := EncodeSegment(payload)
	if err != nil {
		return "", err
	}
	return header + "." + seg, nil
}

// MarshalSegment is EncodeSegment without the read-back, for a builder that
// parses its whole token back with its own parser anyway.
func MarshalSegment(v interface{}) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// CheckHeaderSize refuses a header segment over MaxHeaderBytes, the bound
// DecodeHeaderSegment and jose/jws.Verify apply.
func CheckHeaderSize(seg string) error {
	if len(seg) > maxHeaderSegment {
		return fmt.Errorf("%w: header is over %d bytes", jose.ErrMalformed, MaxHeaderBytes)
	}
	return nil
}

// CheckHeaderToSign refuses, before anything is signed, a header segment a
// verifier would refuse for its size; the kid is what a caller can make long.
func CheckHeaderToSign(seg, kid string) error {
	if CheckHeaderSize(seg) != nil {
		return fmt.Errorf("%w: the JOSE header is over %d bytes (kid of %d bytes), the most a verifier reads",
			jose.ErrInvalidArgument, MaxHeaderBytes, len(kid))
	}
	return nil
}

// MaxHeaderBytes bounds a decoded JOSE header: jose/jws's bound, so the SDK
// refuses what jws.Verify would and nothing more.
const MaxHeaderBytes = jws.MaxHeaderBytes

// maxHeaderSegment is the base64url length of MaxHeaderBytes, unpadded.
const maxHeaderSegment = (4*MaxHeaderBytes + 2) / 3

// DecodeHeaderSegment is DecodeSegmentObject for a JOSE header: a segment
// over 64 KiB, which jose/jws.Verify would refuse, is refused before it is
// decoded, so a large header costs nothing on any route.
func DecodeHeaderSegment(seg string) (map[string]interface{}, error) {
	if err := CheckHeaderSize(seg); err != nil {
		return nil, err
	}
	return DecodeSegmentObject(seg)
}

// DecodeSegmentObject reads one base64url segment of a compact JWS, a header
// or a payload: jose.DecodeSegment (RFC 7515 §2, pad bits zero per RFC 4648
// §3.5), then DecodeJSONObject.
func DecodeSegmentObject(seg string) (map[string]interface{}, error) {
	b, err := jose.DecodeSegment(seg)
	if err != nil {
		return nil, err
	}
	return DecodeJSONObject(b)
}

// DecodeJSONObject reads a JWT header, payload or disclosure value by module
// jose's rules (one value, valid UTF-8, no duplicate key, bounded depth), so
// the SDK reads the bytes a signature covers the way jose/jws.Verify does,
// and gives numbers as float64, as encoding/json does.
func DecodeJSONObject(data []byte) (map[string]interface{}, error) {
	obj, err := jose.DecodeJSONObject(data)
	if err != nil {
		return nil, err
	}
	if err := FloatNumbersInPlace(obj); err != nil {
		return nil, err
	}
	return obj, nil
}

// FloatNumbersInPlace is FloatNumbers on a tree nothing else holds, such as
// one just decoded: it changes v itself instead of copying it, so a payload
// costs one tree, not two, before its signature is checked.
func FloatNumbersInPlace(v map[string]interface{}) error {
	_, err := numbers(v, false, true)
	return err
}

// FloatNumbers returns a copy of v with every json.Number as the float64
// encoding/json would give: integers past 2^53 are rounded, as there.
func FloatNumbers(v interface{}) (interface{}, error) {
	return numbers(v, false, false)
}

// FloatNumbersExact is FloatNumbers for data the caller will sign: an
// integer literal (no '.', 'e' or 'E') past ±2^53 stays a json.Number, so its
// digits are not changed.
func FloatNumbersExact(v interface{}) (interface{}, error) {
	return numbers(v, true, false)
}

func numbers(v interface{}, exact, inPlace bool) (interface{}, error) {
	switch t := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(t.String(), 64)
		if err != nil {
			// Refused in both modes, so what is built here can be read back.
			// Read input is malformed; data a caller is building is the
			// caller's mistake.
			sentinel := jose.ErrMalformed
			if exact {
				sentinel = jose.ErrInvalidArgument
			}
			// The *strconv.NumError would repeat the whole literal.
			var ne *strconv.NumError
			if errors.As(err, &ne) {
				err = ne.Err
			}
			return nil, fmt.Errorf("%w: number %.32q does not fit a float64: %w", sentinel, t.String(), err)
		}
		if exact && !strings.ContainsAny(t.String(), ".eE") {
			// An integer literal: float64 holds it exactly up to 2^53.
			if i, err := strconv.ParseInt(t.String(), 10, 64); err != nil || i > 1<<53 || i < -(1<<53) {
				return t, nil
			}
		}
		return f, nil
	case map[string]interface{}:
		out := t
		if !inPlace {
			out = make(map[string]interface{}, len(t))
		}
		for k, el := range t {
			c, err := numbers(el, exact, inPlace)
			if err != nil {
				return nil, err
			}
			out[k] = c
		}
		return out, nil
	case []interface{}:
		out := t
		if !inPlace {
			out = make([]interface{}, len(t))
		}
		for i, el := range t {
			c, err := numbers(el, exact, inPlace)
			if err != nil {
				return nil, err
			}
			out[i] = c
		}
		return out, nil
	}
	return v, nil
}

// registeredClaims are the claims a VC-JOSE-COSE JWT payload carries beside
// the document: those of RFC 7519 §4.1, cnf (RFC 7800 §3.1) and nonce (OpenID
// Connect Core 1.0 §2). Another claim (azp, scope, status, ...) is a member of
// the document when a context defines it; jsonldform.CheckToken ignores it
// otherwise.
var registeredClaims = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "cnf", "nonce"}

// WithoutRegisteredClaims returns the document of a vc+jwt, vc+sd-jwt, vp+jwt
// or vp+sd-jwt payload: a shallow copy without the registered JWT claims.
// They are claims of the token, read as their registry defines them
// (VC-JOSE-COSE §3.1.3, a non-normative section). Reading them as JSON-LD
// terms instead would refuse valid tokens: the 2.0 context defines iss, sub
// and aud as identifiers, which RFC 7519 does not require them to be, and it
// does not define jti or nonce. Leaving them out of JSON-LD processing is
// this SDK's reading; no section states it.
//
// It is not for a vc+cose or vp+cose: their claims are in the CWT Claims
// header, so a sub or a jti in the payload is a member of the document.
func WithoutRegisteredClaims(payload map[string]interface{}) map[string]interface{} {
	return WithoutMembers(payload, registeredClaims...)
}

// WithoutMembers returns a shallow copy of m without the named members.
func WithoutMembers(m map[string]interface{}, names ...string) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = v
	}
	for _, name := range names {
		delete(out, name)
	}
	return out
}
