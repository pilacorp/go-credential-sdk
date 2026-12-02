// Package joseenv reads and builds the tokens of W3C vc-jose-cose for the
// credential (vc+jwt, vc+sd-jwt) and presentation (vp+jwt, vp+sd-jwt) paths,
// so both apply one copy of the JWS, SD-JWT (RFC 9901) and claim rules. Each
// path passes a Profile with its media types and the claims a parsed token
// may not take from a disclosure, then checks the document on its own.
package joseenv

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	josesdjwt "github.com/pilacorp/go-credential-sdk/jose/sdjwt"

	"github.com/pilacorp/go-credential-sdk/credential/common/sdjwt"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/kbjwt"
	"github.com/pilacorp/go-credential-sdk/credential/internal/sdclaims"
)

// Profile is what differs between the credential and the presentation path.
type Profile struct {
	// TypeName names the Go type in the typ error, e.g. "JOSECredential".
	TypeName string
	// PlainTyp and SDTyp are the media types vc-jose-cose gives the token
	// secured with JWS (§3.1) and with SD-JWT (§3.2).
	PlainTyp, SDTyp string
	// SignedClaims may neither hold concealed parts nor come from a
	// disclosure in a parsed SD-JWT (sdclaims).
	SignedClaims []string
}

// Accepts reports whether typ names either media type. The comparison is
// case-insensitive and treats a value without "/" as "application/" + value,
// per RFC 7515 §4.1.9.
func (p Profile) Accepts(typ string) bool {
	h := jws.Header{"typ": typ}
	return h.TypIs(p.PlainTyp) || h.TypIs(p.SDTyp)
}

// Typ is the media type of a token secured as an SD-JWT when sd is set, and
// as a JWS otherwise. A verifier routes on it, so it follows how the token is
// secured, decoy digests included: they still need SD-JWT processing.
func (p Profile) Typ(sd bool) string {
	if sd {
		return p.SDTyp
	}
	return p.PlainTyp
}

// Token is a vc-jose-cose token: the JWS in compact form and, when secured as
// an SD-JWT, its disclosures and Key Binding JWT (RFC 9901 §4).
type Token struct {
	SigningInput string // base64url(header) "." base64url(payload)
	Signature    string // empty until signed
	SD           bool   // the typ header names the SD-JWT media type
	Disclosures  []string
	KBJWT        string
}

var compactJWS = regexp.MustCompile(`^[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+$`)

// Open parses raw under p and returns the token and the claims a caller reads:
// the payload once the disclosures are put back (RFC 9901 §7.1) for an
// SD-JWT, the payload as signed otherwise. It checks no signature.
func Open(raw string, p Profile) (Token, map[string]interface{}, error) {
	raw = strings.TrimSpace(strings.Trim(raw, "\""))

	// A tilde means disclosures follow the signature. jose/sdjwt.Split reads
	// the combined form, a trailing KB-JWT included, and refuses duplicates,
	// empty disclosures and a missing trailing ~.
	var tok Token
	issuerJWT := raw
	combined := strings.Contains(raw, "~")
	if combined {
		ij, ds, kb, err := josesdjwt.Split(raw)
		if err != nil {
			return Token{}, nil, fmt.Errorf("failed to parse SD-JWT: %w", err)
		}
		issuerJWT, tok.Disclosures, tok.KBJWT = ij, ds, kb
	} else if !compactJWS.MatchString(raw) {
		return Token{}, nil, fmt.Errorf("invalid JWT or SD-JWT format")
	}

	parts := strings.Split(issuerJWT, ".")
	tok.SigningInput = parts[0] + "." + parts[1]
	if len(parts) == 3 {
		tok.Signature = parts[2]
	}

	// Read by module jose's rules: over 64 KiB, a duplicate key, invalid
	// UTF-8 or trailing data is refused, as jose/jws.Verify refuses it.
	header, err := jwtutil.DecodeHeaderSegment(parts[0])
	if err != nil {
		return Token{}, nil, fmt.Errorf("failed to decode header: %w", err)
	}
	typ, _ := header["typ"].(string)
	if !p.Accepts(typ) {
		return Token{}, nil, fmt.Errorf("invalid typ header for %s: got %.64q, want %q or %q",
			p.TypeName, typ, p.PlainTyp, p.SDTyp)
	}
	// The media type says how the token was secured. The plain one is a JWS,
	// so _sd or _sd_alg in its payload are claims like any other (RFC 7519
	// §4); only disclosures after the signature contradict it. The SD-JWT one
	// ends in "~", which a Verifier that expects one MUST check (RFC 9901 §4).
	tok.SD = jws.Header{"typ": typ}.TypIs(p.SDTyp)
	if !tok.SD && combined {
		return Token{}, nil, fmt.Errorf("typ %.64q does not match the SD-JWT format", typ)
	}
	if tok.SD && !combined {
		return Token{}, nil, fmt.Errorf("failed to parse SD-JWT: %w: a %s token ends in \"~\"", jose.ErrMalformed, p.SDTyp)
	}

	payloadBytes, err := jose.DecodeSegment(parts[1])
	if err != nil {
		return Token{}, nil, fmt.Errorf("failed to decode payload: %w", err)
	}
	signed, err := jwtutil.DecodeJSONObject(payloadBytes)
	if err != nil {
		return Token{}, nil, fmt.Errorf("failed to unmarshal payload: %w", err)
	}

	if !tok.SD {
		if err := refuseVCVPClaims(signed); err != nil {
			return Token{}, nil, err
		}
		return tok, signed, nil
	}

	// Reconstruct strips the _sd arrays and _sd_alg, so it runs whenever the
	// token is an SD-JWT, not only when a disclosure arrived. It applies RFC
	// 9901 §7.1: undisclosed array elements removed (step 3d), names "_sd"
	// and "..." refused (step 3c.ii.2), duplicate digests refused (step 4).
	// It deep-copies, so signed stays what the signature covers.
	if err := sdclaims.RequireNotConcealed(signed, p.SignedClaims); err != nil {
		return Token{}, nil, fmt.Errorf("invalid %s payload: %w", p.SDTyp, err)
	}
	claims, err := sdjwt.Reconstruct(signed, tok.Disclosures, true)
	if err != nil {
		return Token{}, nil, fmt.Errorf("failed to reconstruct SD-JWT payload: %w", err)
	}
	if err := sdclaims.RequireSigned(signed, claims, p.SignedClaims); err != nil {
		return Token{}, nil, fmt.Errorf("invalid %s payload: %w", p.SDTyp, err)
	}
	// Reconstruction keeps every signed name, so this covers signed and
	// disclosed claims alike.
	if err := refuseVCVPClaims(claims); err != nil {
		return Token{}, nil, err
	}
	return tok, claims, nil
}

// refuseVCVPClaims applies vc-jose-cose §1.1.2.1, "The JWT Claim Names vc and
// vp MUST NOT be present in any JWT Claims Set", to the claims a reader gets,
// signed or disclosed. Claim names are case-sensitive (RFC 7519 §10.1.1), so
// "VC" is another claim and passes.
func refuseVCVPClaims(claims map[string]interface{}) error {
	for _, name := range []string{"vc", "vp"} {
		if _, ok := claims[name]; ok {
			return fmt.Errorf("invalid vc-jose-cose: the payload carries a '%s' claim, which a vc-jose-cose token must not use", name)
		}
	}
	return nil
}

// Assemble encodes the header {typ, alg, kid} and payload of an unsigned
// token, typ following sd (Profile.Typ). The caller parses Placeholder back
// with its own parser, so the segments are not read back here.
func Assemble(p Profile, alg, kid string, payload map[string]interface{}, sd bool, disclosures []string) (Token, error) {
	header, err := jwtutil.MarshalSegment(map[string]interface{}{"typ": p.Typ(sd), "alg": alg, "kid": kid})
	if err != nil {
		return Token{}, fmt.Errorf("failed to marshal header: %w", err)
	}
	if err := jwtutil.CheckHeaderToSign(header, kid); err != nil {
		return Token{}, err
	}
	body, err := jwtutil.MarshalSegment(payload)
	if err != nil {
		return Token{}, fmt.Errorf("failed to marshal payload: %w", err)
	}
	return Token{SigningInput: header + "." + body, SD: sd, Disclosures: NonEmpty(disclosures)}, nil
}

// JWS is the signed JWT, or the signing input while unsigned.
func (t Token) JWS() string {
	if t.Signature == "" {
		return t.SigningInput
	}
	return t.SigningInput + "." + t.Signature
}

// SDJWT is the SD-JWT without its KB-JWT, the string a KB-JWT's sd_hash
// covers (RFC 9901 §4.3.1): the JWS, then each disclosure, each after a "~",
// then the final "~". A token secured as a plain JWS is its JWS. The final
// "~" is written with no disclosure left too: the payload still holds the
// digests, and a token whose typ says SD-JWT must have that shape.
func (t Token) SDJWT() string {
	if !t.SD {
		return t.JWS()
	}
	var sb strings.Builder
	sb.WriteString(t.JWS())
	for _, d := range t.Disclosures {
		sb.WriteString("~")
		sb.WriteString(d)
	}
	sb.WriteString("~")
	return sb.String()
}

// String is the token to hand on: SDJWT followed by the KB-JWT, if any
// (RFC 9901 §4).
func (t Token) String() string {
	if !t.SD {
		return t.JWS()
	}
	return t.SDJWT() + t.KBJWT
}

// Hash is the hex SHA-256 of SDJWT, the token's identity. A KB-JWT is left
// out: each presentation adds a fresh one, and RFC 9901 §4.3.1 binds it to
// these same bytes through sd_hash. An unsigned token has no identity yet.
func (t Token) Hash(kind string) (string, error) {
	if t.Signature == "" {
		return "", fmt.Errorf("%s must be signed before hashing", kind)
	}
	sum := sha256.Sum256([]byte(t.SDJWT()))
	return hex.EncodeToString(sum[:]), nil
}

// Placeholder is String with a placeholder signature of the final length, the
// bytes a reader will get once t is signed, so a builder can run the parser's
// rules and size caps before anything is signed.
func (t Token) Placeholder() string {
	t.Signature = jwtutil.PlaceholderSignature()
	return t.String()
}

// CheckSplittable refuses an SD-JWT that jose/sdjwt.Split, which every reader
// runs first, would refuse once signed: over 1 MiB or 1000 disclosures. The
// kid's length moves the size, so it runs again once the key is resolved.
func (t Token) CheckSplittable() error {
	if !t.SD {
		return nil
	}
	_, _, _, err := josesdjwt.Split(t.Placeholder())
	return err
}

// Signed decodes the payload the signature covers.
func (t Token) Signed() (map[string]interface{}, error) {
	_, seg, _ := strings.Cut(t.SigningInput, ".")
	payload, err := jwtutil.DecodeSegmentObject(seg)
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	return payload, nil
}

// Recreate reads the signed payload with the token's disclosures through
// jose/sdjwt, under the payload's _sd_alg (sha-256 when absent). The token
// was parsed or built under the same rules, so an error here means the
// payload or the disclosures changed since.
func (t Token) Recreate() (*josesdjwt.Recreated, error) {
	payload, err := t.Signed()
	if err != nil {
		return nil, err
	}
	given := make([]josesdjwt.Disclosure, len(t.Disclosures))
	for i, d := range t.Disclosures {
		given[i] = josesdjwt.Disclosure{Encoded: d}
	}
	r, err := josesdjwt.RecreateWithOptions(payload, given, josesdjwt.RecreateOptions{Algorithms: []string{sdclaims.HashAlg(payload)}})
	if err != nil {
		return nil, fmt.Errorf("read the token's disclosures: %w", err)
	}
	return r, nil
}

// Presentable refuses a token a holder cannot present a subset of: one
// nobody signed; one that already carries a KB-JWT, since a Holder that
// receives an SD-JWT+KB rejects it (RFC 9901 §7.2); and one with nothing
// disclosable. The last is read from SD, the field Serialize and the typ
// header read: a token carrying only decoy digests, and one that came out of
// an earlier selection of nothing, are SD-JWTs with no disclosure left.
func (t Token) Presentable(kind string) error {
	if t.Signature == "" {
		return fmt.Errorf("cannot present an unsigned %s", kind)
	}
	if t.KBJWT != "" {
		return fmt.Errorf("cannot present a %s that already carries a key binding JWT; present the token as issued, which has none", kind)
	}
	if !t.SD {
		return fmt.Errorf("%s carries no disclosures; nothing to present selectively", kind)
	}
	return nil
}

// MissingParents lists the disclosures selected lacks: those of concealed
// claims that a selected disclosure is nested in (RFC 9901 §4.2.6; the
// Holder checks each selected digest is reachable, §7.2). Each chain is
// listed innermost first, each disclosure once, in the order of selected.
// first is the first selected disclosure with a missing parent. A selected
// disclosure that is not the token's is skipped; parsing the selection
// refuses it.
func (t Token) MissingParents(selected []string) (first string, missing []string, err error) {
	r, err := t.Recreate()
	if err != nil {
		return "", nil, err
	}
	chosen := make(map[string]bool, len(selected))
	for _, d := range selected {
		chosen[d] = true
	}
	listed := map[string]bool{}
	for _, d := range selected {
		h, err := josesdjwt.DigestWith(d, r.Alg)
		if err != nil {
			return "", nil, err
		}
		ancestors, ok := r.Ancestors(h)
		if !ok {
			continue
		}
		for i := len(ancestors) - 1; i >= 0; i-- {
			p := ancestors[i].Encoded
			if chosen[p] || listed[p] {
				continue
			}
			listed[p] = true
			if first == "" {
				first = d
			}
			missing = append(missing, p)
		}
	}
	return first, missing, nil
}

// Select is the same signed JWT carrying only selected, without a KB-JWT:
// how a holder reveals a subset. Empty strings are dropped.
func (t Token) Select(selected []string) Token {
	return Token{SigningInput: t.SigningInput, Signature: t.Signature, SD: true, Disclosures: NonEmpty(selected)}
}

// KeyBinding is what a KB-JWT on t is bound to and checked against.
func (t Token) KeyBinding() (kbjwt.Presented, error) {
	signed, err := t.Signed()
	if err != nil {
		return kbjwt.Presented{}, err
	}
	return kbjwt.Presented{Signed: signed, SDJWT: t.SDJWT(), KBJWT: t.KBJWT}, nil
}

// NonEmpty returns ds without empty strings, which RFC 9901 §4 does not let
// a disclosure be. A caller's empty entry was always skipped when the token
// was written; dropping it on the way in keeps one rule.
func NonEmpty(ds []string) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}
