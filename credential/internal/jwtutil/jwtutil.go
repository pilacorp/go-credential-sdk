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
	"math"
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
// That is what the soft-revocation check compares against. Per vc-jose-cose
// § Claims these time claims describe the signature, not the credential, and are
// "different from the validFrom and validUntil properties" — so nothing here is
// derived from the validity period. exp is left out because the SDK has no
// signature expiry policy to state, and nbf because the spec calls its use NOT
// RECOMMENDED.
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

// checkTimeClaimsAt is CheckTimeClaims at the time now. Each claim is read by
// jose/jwt.DateClaim, so the fraction RFC 7519 §2 allows is compared as
// written and a value that is not a number, null included, is refused.
func checkTimeClaimsAt(payload map[string]interface{}, now time.Time, leeway time.Duration) error {
	nbf, ok, err := jwt.DateClaim(payload, "nbf")
	if err != nil {
		return fmt.Errorf("invalid %w", err)
	}
	if ok && now.Add(leeway).Before(nbf) {
		return fmt.Errorf("signature is not valid before %s (nbf)", nbf.Format(time.RFC3339Nano))
	}

	exp, ok, err := jwt.DateClaim(payload, "exp")
	if err != nil {
		return fmt.Errorf("invalid %w", err)
	}
	if ok && !now.Add(-leeway).Before(exp) {
		return fmt.Errorf("signature expired at %s (exp)", exp.Format(time.RFC3339Nano))
	}

	return nil
}

// NumericClaim reads a NumericDate claim. JSON numbers decode as float64, but a
// decoder set to UseNumber yields json.Number, and claims assembled in memory
// before signing are still int64. A NumericDate may have a fraction (RFC 7519
// §2), which is dropped as NumericDate drops it; a value outside the seconds
// time.Time holds is refused, and so is null, which is not a NumericDate.
func NumericClaim(payload map[string]interface{}, name string) (int64, bool, error) {
	raw, ok := payload[name]
	if !ok {
		return 0, false, nil
	}
	sec, err := NumericDate(raw)
	if err != nil {
		return 0, false, fmt.Errorf("invalid %s %w", name, err)
	}

	return sec, true, nil
}

// NumericDate reads one NumericDate value as NumericClaim does, as whole
// seconds since the epoch: any number time.Time holds, zero and negative
// values included (RFC 7519 §2). It differs from §2 only in dropping the
// fraction to the second it falls in, the second jose/jwt reads exp and nbf
// at, so -1.5 is second -2.
func NumericDate(raw interface{}) (int64, error) {
	var sec int64
	switch t := raw.(type) {
	case float64:
		v, ok := secondsFromFloat(t)
		if !ok {
			return 0, fmt.Errorf("value: %s", errtext.Clip(fmt.Sprint(raw)))
		}
		sec = v
	case int64:
		sec = t
	case json.Number:
		v, err := t.Int64()
		if err != nil {
			f, ferr := t.Float64()
			if ferr != nil {
				return 0, fmt.Errorf("value: %w", ferr)
			}
			var ok bool
			if v, ok = secondsFromFloat(f); !ok {
				return 0, fmt.Errorf("value: %s", errtext.Clip(fmt.Sprint(raw)))
			}
		}
		sec = v
	default:
		return 0, fmt.Errorf("type: %T", raw)
	}
	if sec < minUnix || sec > maxUnix {
		return 0, fmt.Errorf("value: %s", errtext.Clip(fmt.Sprint(raw)))
	}

	return sec, nil
}

// maxUnix is the last second time.Time holds: time.Unix adds the seconds from
// year 1 to 1970 to its argument, so a larger value wraps to a date in the
// past and a far-future nbf would read as long gone. jose/jwt, a separate
// module, holds the same bound.
const maxUnix = math.MaxInt64 - 62135596800

// minUnix is the first second whose date time.Time computes; jose/jwt holds
// the same bound.
const minUnix = -9223372028741760000

// secondsFromFloat floors f to whole seconds. Go leaves the conversion of a
// float64 outside the int64 range, or of NaN, to the CPU, so the same claim
// would pass on one machine and fail on another; those values are refused.
func secondsFromFloat(f float64) (int64, bool) {
	if !(f > math.MinInt64 && f < math.MaxInt64) {
		return 0, false
	}
	return int64(math.Floor(f)), true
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
// own kind (RFC 8725 §3.12). The caller prefixes the error with what it read.
func KindClaims(claims map[string]interface{}) (vc, vp bool, err error) {
	_, vc = claims["vc"]
	_, vp = claims["vp"]
	if vc && vp {
		return false, false, errors.New("carries both vc and vp claims; its kind is ambiguous")
	}
	return vc, vp, nil
}

// DecodePayload decodes the payload of a compact JWT without checking its
// signature. The caller verifies the signature, or reads only claims whose
// worth does not depend on it.
func DecodePayload(token string) (map[string]interface{}, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid JWT format")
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
