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
	"slices"
	"strings"

	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
	josesdjwt "github.com/pilacorp/go-credential-sdk/jose/sdjwt"

	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/sdjwt"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/sdclaims"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// Profile is what differs between the credential and the presentation path.
type Profile struct {
	// Kind names what the token secures in error texts: "credential" or
	// "presentation".
	Kind string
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

	// signed is the payload Open decoded from signedFor, kept so the checks
	// after parsing do not decode a payload of up to 1 MiB again. Copies of
	// a Token share it, so nothing modifies it; Signed decodes afresh once
	// SigningInput no longer equals signedFor.
	signed    map[string]interface{}
	signedFor string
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
		return Token{}, nil, fmt.Errorf("invalid JWT or SD-JWT format: %w", jose.ErrMalformed)
	}

	// Three parts: compactJWS matched, or jose/sdjwt.Split checked the
	// Issuer-signed JWT.
	parts := strings.Split(issuerJWT, ".")
	tok.SigningInput, tok.Signature = parts[0]+"."+parts[1], parts[2]

	// Read by module jose's rules: over 64 KiB, a duplicate key, invalid
	// UTF-8 or trailing data is refused, as jose/jws.Verify refuses it.
	header, err := jwtutil.DecodeHeaderSegment(parts[0])
	if err != nil {
		return Token{}, nil, fmt.Errorf("failed to decode header: %w", err)
	}
	// A typ that is absent, not a string, or names another type wraps
	// jws.ErrUnsupportedHeader, as the VC 1.1 JWT route's typ rule does.
	rawTyp, present := header["typ"]
	typ, isString := rawTyp.(string)
	if !isString || !p.Accepts(typ) {
		got := "no typ"
		if present {
			got = errtext.Value(rawTyp)
		}
		return Token{}, nil, fmt.Errorf("invalid typ header for %s: got %s, want %q or %q: %w",
			p.TypeName, got, p.PlainTyp, p.SDTyp, jws.ErrUnsupportedHeader)
	}
	if err := jwtutil.CheckCty(header); err != nil {
		return Token{}, nil, err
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
		if err := checkClaims(signed); err != nil {
			return Token{}, nil, err
		}
		return tok, signed, nil
	}

	// Reconstruction strips the _sd arrays and _sd_alg, so it runs whenever
	// the token is an SD-JWT, not only when a disclosure arrived.
	claims, err := p.Reconstruct(signed, tok.Disclosures, p.SignedClaims)
	if err != nil {
		return Token{}, nil, err
	}
	// Reconstruction keeps every signed name, so this covers signed and
	// disclosed claims alike.
	if err := checkClaims(claims); err != nil {
		return Token{}, nil, err
	}
	tok.signed, tok.signedFor = signed, tok.SigningInput
	return tok, claims, nil
}

// checkClaims refuses vc and vp, then any registered claim of the wrong type.
func checkClaims(claims map[string]interface{}) error {
	if err := RefuseVCVPClaims(claims); err != nil {
		return err
	}
	return jwtutil.CheckClaimTypes(claims)
}

// Reconstruct puts disclosures back into the signed payload (RFC 9901 §7.1:
// undisclosed array elements removed, step 3d; names "_sd" and "..."
// refused, step 3c.ii.2; duplicate digests refused, step 4) and refuses a
// token whose disclosures conceal part of, or supply, one of keep. The
// parser keeps p.SignedClaims; a builder may keep more, the claims it must
// not make disclosable. signed is not modified.
func (p Profile) Reconstruct(signed map[string]interface{}, disclosures, keep []string) (map[string]interface{}, error) {
	if err := sdclaims.RequireNotConcealed(signed, keep); err != nil {
		return nil, fmt.Errorf("invalid %s payload: %w", p.SDTyp, err)
	}
	claims, err := sdjwt.Reconstruct(signed, disclosures, true)
	if err != nil {
		return nil, fmt.Errorf("failed to reconstruct SD-JWT payload: %w", err)
	}
	if err := sdclaims.RequireSigned(signed, claims, keep); err != nil {
		return nil, fmt.Errorf("invalid %s payload: %w", p.SDTyp, err)
	}
	return claims, nil
}

// RefuseVCVPClaims applies vc-jose-cose §1.1.2.1, "The JWT Claim Names vc and
// vp MUST NOT be present in any JWT Claims Set", to the claims a reader gets,
// signed or disclosed. "VC" and "VP" are refused too, as an SDK rule: claim names
// are case-sensitive (RFC 7519 §10.1.1), but a reader that ignores case would
// take one for a second document, with an issuer or holder nobody compared with
// the signer. The COSE routes apply it to the payload of a vc+cose or vp+cose
// message too, also as an SDK rule: §1.1.2.1 covers JWT only.
func RefuseVCVPClaims(claims map[string]interface{}) error {
	for _, name := range []string{"vc", "vp"} {
		if _, ok := claims[name]; ok {
			return fmt.Errorf("invalid vc-jose-cose: the payload carries a '%s' claim, which a vc-jose-cose token must not use: %w", name, jose.ErrMalformed)
		}
		if err := vcdm.RefuseCaseVariant("the payload", claims, name); err != nil {
			return fmt.Errorf("invalid vc-jose-cose: %w", err)
		}
	}
	return nil
}

// Unsigned is what a builder secures: the payload, whether it is secured as
// an SD-JWT, and the disclosures. The builder decides SD: a credential
// follows the payload's _sd_alg, a presentation the paths it was asked to
// make disclosable, so an _sd_alg among its custom claims does not change
// how it is secured.
type Unsigned struct {
	Payload     map[string]interface{}
	SD          bool
	Disclosures []string
}

// Seal assembles u under p in two passes and returns the token to sign and
// the key its header names; the SDK never signs what it cannot parse back.
// The first pass names kid with a provisional ES256 and hands parseBack the
// token with a placeholder signature of the final length, so the parser's
// rules and size caps run on the bytes a reader will get before resolve,
// which may cost a network call. signerRule, when not nil, then runs what
// the signer must not do and a reader cannot see; its error is returned as
// it is. The second pass names the key resolve returns. Only alg and kid
// change, and no parse rule reads them, so only the size jose/sdjwt.Split
// caps, which the kid's length moves, is checked again.
func (p Profile) Seal(u Unsigned, kid string, parseBack func(placeholder string) error,
	signerRule func() error, resolve func() (jwt.SigningKey, error)) (Token, jwt.SigningKey, error) {
	draft, err := p.assemble(u, jwt.SigningKey{ID: kid, Alg: jwt.AlgES256})
	if err != nil {
		return Token{}, jwt.SigningKey{}, err
	}
	if err := parseBack(draft.Placeholder()); err != nil {
		return Token{}, jwt.SigningKey{}, p.cannotParseBack(u.SD, err)
	}
	if signerRule != nil {
		if err := signerRule(); err != nil {
			return Token{}, jwt.SigningKey{}, err
		}
	}
	key, err := resolve()
	if err != nil {
		return Token{}, jwt.SigningKey{}, err
	}
	tok, err := p.assemble(u, key)
	if err != nil {
		return Token{}, jwt.SigningKey{}, err
	}
	if err := tok.checkSplittable(); err != nil {
		return Token{}, jwt.SigningKey{}, p.cannotParseBack(u.SD, err)
	}
	return tok, key, nil
}

// cannotParseBack is the refusal, before signing, of a token the parser
// refuses: err is the parser's reason.
func (p Profile) cannotParseBack(sd bool, err error) error {
	if sd {
		return fmt.Errorf("invalid SD-JWT disclosures: the SDK cannot parse back this %s: %w", p.Kind, err)
	}
	return fmt.Errorf("the SDK cannot parse back this %s: %w", p.Kind, err)
}

// assemble encodes the header {typ, alg, kid} and payload of an unsigned
// token, typ following u.SD (Profile.Typ). Seal parses the result back, so
// the segments are not read back here.
func (p Profile) assemble(u Unsigned, key jwt.SigningKey) (Token, error) {
	header, err := jwtutil.MarshalSegment(map[string]interface{}{"typ": p.Typ(u.SD), "alg": key.Alg, "kid": key.ID})
	if err != nil {
		return Token{}, fmt.Errorf("failed to marshal header: %w", err)
	}
	if err := jwtutil.CheckHeaderToSign(header, key.ID); err != nil {
		return Token{}, err
	}
	body, err := jwtutil.MarshalSegment(u.Payload)
	if err != nil {
		return Token{}, fmt.Errorf("failed to marshal payload: %w", err)
	}
	return Token{SigningInput: header + "." + body, SD: u.SD, Disclosures: nonEmpty(u.Disclosures)}, nil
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
// kind is the Profile.Kind that error texts name.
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

// checkSplittable refuses an SD-JWT that jose/sdjwt.Split, which every reader
// runs first, would refuse once signed: over 1 MiB or 1000 disclosures.
func (t Token) checkSplittable() error {
	if !t.SD {
		return nil
	}
	_, _, _, err := josesdjwt.Split(t.Placeholder())
	return err
}

// Signed is the payload the signature covers. The map may be shared with
// other copies of t: the caller must not modify it.
func (t Token) Signed() (map[string]interface{}, error) {
	if t.signed != nil && t.signedFor == t.SigningInput {
		return t.signed, nil
	}
	_, seg, _ := strings.Cut(t.SigningInput, ".")
	payload, err := jwtutil.DecodeSegmentObject(seg)
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	return payload, nil
}

// Recreate reads the signed payload with the token's disclosures through
// jose/sdjwt, under the payload's _sd_alg (sha-256 when absent) and the
// algorithms sdjwt.Reconstruct accepts. The token was parsed or built under
// the same rules, so an error here means the payload or the disclosures
// changed since.
func (t Token) Recreate() (*josesdjwt.Recreated, error) {
	payload, err := t.Signed()
	if err != nil {
		return nil, err
	}
	return recreate(payload, t.Disclosures)
}

func recreate(payload map[string]interface{}, disclosures []string) (*josesdjwt.Recreated, error) {
	given := make([]josesdjwt.Disclosure, len(disclosures))
	for i, d := range disclosures {
		given[i] = josesdjwt.Disclosure{Encoded: d}
	}
	r, err := josesdjwt.RecreateWithOptions(payload, given, josesdjwt.RecreateOptions{Algorithms: sdjwt.SupportedHashAlgorithms()})
	if err != nil {
		return nil, fmt.Errorf("read the token's disclosures: %w", err)
	}
	return r, nil
}

// RequireNoRootDigests is the builder's side of RequireNotWithheld: it
// refuses to sign an SD-JWT whose payload root holds digests, a concealed
// top-level claim or a digest with no disclosure (a decoy). The builders
// write no exp or nbf, so once a top-level digest is undisclosed, Verify
// cannot rule out a withheld exp or nbf and refuses the token. The refusal
// names the concealed claims as the disclosures give them, not as the
// caller's paths spell them. Root concealment arises only in tokens from
// other signers.
func RequireNoRootDigests(kind string, payload map[string]interface{}, disclosures []string) error {
	if _, ok := payload["_sd"]; !ok {
		return nil
	}
	r, err := recreate(payload, disclosures)
	if err != nil {
		return err
	}
	root := r.Issued()
	var causes, names []string
	for name, n := range root.Fields {
		if n.Disclosed {
			names = append(names, fmt.Sprintf("%q", name))
		}
	}
	switch len(names) {
	case 0:
	case 1:
		causes = append(causes, "the top-level claim "+names[0]+" is concealed")
	default:
		slices.Sort(names)
		causes = append(causes, "the top-level claims "+strings.Join(names, ", ")+" are concealed")
	}
	if root.HiddenFields > 0 {
		causes = append(causes, fmt.Sprintf("%d top-level digest(s) have no disclosure", root.HiddenFields))
	}
	if len(causes) == 0 {
		return nil // an empty _sd: no digest, as RequireNotWithheld reads it
	}
	return fmt.Errorf("%s, and this builder writes no exp or nbf, so the %s fails Verify "+
		"whenever a top-level digest is undisclosed: conceal claims below the top level instead",
		strings.Join(causes, " and "), kind)
}

// RequireNotWithheld refuses an SD-JWT whose claims, the payload the checks
// about to run read, lack one of the claims in read while the signed payload
// root holds digests with no disclosure: one of them may be that claim,
// withheld by the holder, and a verifier cannot tell (RFC 9901 §9.7:
// verifiers "need to operate as though security-critical claims might be
// selectively disclosable"). A token that is not an SD-JWT, whose claims
// carry every claim in read, or whose root digests are all disclosed, passes.
func (t Token) RequireNotWithheld(kind string, claims map[string]interface{}, read []string) error {
	if !t.SD || len(read) == 0 {
		return nil
	}
	payload, err := t.Signed()
	if err != nil {
		return err
	}
	if _, ok := payload["_sd"]; !ok {
		return nil // nothing at the root is concealed
	}
	var missing []string
	for _, c := range read {
		if _, ok := claims[c]; !ok {
			missing = append(missing, c)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	r, err := t.Recreate()
	if err != nil {
		return err
	}
	if n := r.Issued().HiddenFields; n > 0 {
		return fmt.Errorf("the %s lacks %s while %d top-level claim(s) are concealed and not disclosed; "+
			"any of them may be one of those, so the checks that read them cannot run: "+
			"present the %s with its top-level disclosures, or sign one that states them in the clear",
			kind, strings.Join(missing, ", "), n, kind)
	}
	return nil
}

// SDHash is the sd_hash a KB-JWT on t carries: the digest of SDJWT under the
// payload's _sd_alg (RFC 9901 §4.3.1), so the holder signs and the verifier
// checks the same value. The algorithm must be one Recreate accepts.
func (t Token) SDHash() (string, error) {
	signed, err := t.Signed()
	if err != nil {
		return "", err
	}
	alg := sdjwt.DefaultHashAlgorithm
	if v, ok := signed["_sd_alg"]; ok {
		s, isString := v.(string)
		if !isString || !slices.Contains(sdjwt.SupportedHashAlgorithms(), s) {
			return "", fmt.Errorf("_sd_alg %s is not one of %v", errtext.Clip(fmt.Sprint(v)), sdjwt.SupportedHashAlgorithms())
		}
		alg = s
	}
	return josesdjwt.SDHashWith(t.SDJWT(), alg)
}

// Present is the same signed JWT carrying only selected, without a KB-JWT:
// how a holder reveals a subset. Empty strings are dropped. It refuses a
// token nobody signed; one that already carries a KB-JWT, since a Holder that
// receives an SD-JWT+KB rejects it (RFC 9901 §7.2); and one with nothing
// disclosable, read from SD as Serialize and the typ header read it: a token
// carrying only decoy digests, and one that came out of an earlier selection
// of nothing, are SD-JWTs with no disclosure left. A disclosure nested in a
// concealed claim needs that claim's disclosure selected too (§7.2, the
// Holder checks each selected digest is reachable): the refusal is a
// *sdjwt.ParentDisclosureError naming every disclosure to add. A selected
// disclosure that is not the token's passes here; parsing the result
// refuses it. kind is the Profile.Kind that error texts name.
func (t Token) Present(kind string, selected []string) (Token, error) {
	if t.Signature == "" {
		return Token{}, fmt.Errorf("cannot present an unsigned %s", kind)
	}
	if t.KBJWT != "" {
		return Token{}, fmt.Errorf("cannot present a %s that already carries a key binding JWT; present the token as issued, which has none", kind)
	}
	if !t.SD {
		return Token{}, fmt.Errorf("%s carries no disclosures; nothing to present selectively", kind)
	}
	first, missing, err := t.missingParents(selected)
	if err != nil {
		return Token{}, err
	}
	if len(missing) > 0 {
		return Token{}, &sdjwt.ParentDisclosureError{Disclosure: first, Missing: missing}
	}
	out := t
	out.Disclosures, out.KBJWT = nonEmpty(selected), ""
	return out, nil
}

// missingParents lists the disclosures selected lacks: those of concealed
// claims that a selected disclosure is nested in (RFC 9901 §4.2.6; the
// Holder checks each selected digest is reachable, §7.2). Each chain is
// listed innermost first, each disclosure once, in the order of selected.
// first is the first selected disclosure with a missing parent. A selected
// disclosure that is not the token's is skipped.
func (t Token) missingParents(selected []string) (first string, missing []string, err error) {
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

// nonEmpty returns ds without empty strings, which RFC 9901 §4 does not let
// a disclosure be. A caller's empty entry was always skipped when the token
// was written; dropping it on the way in keeps one rule.
func nonEmpty(ds []string) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}
