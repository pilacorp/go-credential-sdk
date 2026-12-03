package vcdm

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// Media types of the enveloped credentials this SDK opens: a credential
// secured with vc-jose-cose as a JWS, an SD-JWT or a COSE_Sign1 (VC-JOSE-COSE
// §6.1.1, §6.1.3, §6.1.5). VCDM 2.0 §4.13 lets the data: URL name any
// enveloping scheme. They are also the typ values of those tokens. A COSE
// token is binary, so its data: URL is base64.
const (
	MediaTypeVCJWT   = "vc+jwt"
	MediaTypeVCSDJWT = "vc+sd-jwt"
	MediaTypeVCCOSE  = "vc+cose"
)

// TypeEnvelopedVC is the type VCDM 2.0 §4.13 gives an enveloped credential.
const TypeEnvelopedVC = "EnvelopedVerifiableCredential"

// CutEnvelopedDataURL splits the id of an enveloped credential,
// data:application/vc+jwt,<token>, data:application/vc+sd-jwt,<token> or
// data:application/vc+cose;base64,<base64>, into its media type and token
// (still base64 for vc+cose). The scheme (RFC 3986 §3.1) and the media type
// (RFC 2045 §5.1) match in any case; the token is returned as written and may
// be empty. ok is false for any other id, including the RFC 2397 forms a JWS
// never needs (";base64" on vc+jwt or vc+sd-jwt, media type parameters, a
// percent-encoded token) and a vc+cose URL without ";base64".
func CutEnvelopedDataURL(id string) (mediaType, token string, ok bool) {
	for _, mt := range []struct{ name, prefix string }{
		{MediaTypeVCJWT, "data:application/" + MediaTypeVCJWT + ","},
		{MediaTypeVCSDJWT, "data:application/" + MediaTypeVCSDJWT + ","},
		{MediaTypeVCCOSE, "data:application/" + MediaTypeVCCOSE + ";base64,"},
	} {
		if len(id) >= len(mt.prefix) && strings.EqualFold(id[:len(mt.prefix)], mt.prefix) {
			return mt.name, id[len(mt.prefix):], true
		}
	}
	return "", "", false
}

// IsEnvelope reports whether entry claims to be an enveloped credential: its
// type names EnvelopedVerifiableCredential or its id is an enveloped data: URL.
// Every reader decides with it whether to hold an entry to OpenEnvelope, so a
// document cannot borrow a data: URL id and be read as a plain credential on
// one route while another refuses it.
func IsEnvelope(entry map[string]interface{}) bool {
	if HasType(entry["type"], TypeEnvelopedVC) {
		return true
	}
	id, _ := entry["id"].(string)
	_, _, isDataURL := CutEnvelopedDataURL(id)
	return isDataURL
}

// OpenEnvelope checks entry is an enveloped credential as VCDM 2.0 §4.13
// defines one and returns the token it carries. Every place that reads an
// envelope calls it, so the presentation that accepts an envelope and the code
// that opens it apply the same rules:
//   - type is EnvelopedVerifiableCredential, as a string or a one-element
//     array: §4.13 says "The type value of the object MUST be
//     EnvelopedVerifiableCredential", so a second type is refused;
//   - @context includes the v2 context. §4.13 asks for a context that defines
//     id, type and EnvelopedVerifiableCredential; v2 is the one that does, and
//     another context or an inline object is refused rather than checked;
//   - id is a data: URL (CutEnvelopedDataURL) with a token;
//   - the token's typ is the media type the URL names, so a vc+jwt is not read
//     under a vc+sd-jwt label or the reverse. Only the header is decoded, the
//     JWS header segment or the COSE protected header (coseTyp); the parser of
//     the credential reads the rest.
//
// Errors do not quote the refused values: they come from the document and are
// not verified yet.
func OpenEnvelope(entry map[string]interface{}) (string, error) {
	if !isOnlyEnvelopedType(entry["type"]) {
		return "", fmt.Errorf("enveloped credential type must be %s and nothing else", TypeEnvelopedVC)
	}
	if !HasType(entry["@context"], ContextV2) {
		return "", fmt.Errorf("enveloped credential @context must include %s", ContextV2)
	}
	id, _ := entry["id"].(string)
	mediaType, token, ok := CutEnvelopedDataURL(id)
	if !ok {
		return "", fmt.Errorf("enveloped credential id must be a data: URL with media type application/%s, application/%s or application/%s",
			MediaTypeVCJWT, MediaTypeVCSDJWT, MediaTypeVCCOSE)
	}
	if token == "" {
		return "", fmt.Errorf("enveloped credential id is a data: URL with no token")
	}
	var typ string
	if mediaType == MediaTypeVCCOSE {
		var err error
		if typ, err = coseTyp(token); err != nil {
			return "", fmt.Errorf("enveloped credential token: %w", err)
		}
	} else {
		headerSeg, _, _ := strings.Cut(token, ".")
		header, err := jwtutil.DecodeHeaderSegment(headerSeg)
		if err != nil {
			return "", fmt.Errorf("enveloped credential token: invalid header: %w", err)
		}
		typ = jws.Header(header).Typ()
	}
	if !TypIs(typ, mediaType) {
		return "", fmt.Errorf("enveloped credential token typ is not application/%s, the media type its data: URL names", mediaType)
	}
	return token, nil
}

// TypIs reports whether a token's typ names mediaType, by the rule of RFC 7515
// §4.1.9 that jws.Header.TypIs applies: "application/" may be left out and the
// match ignores case. A COSE typ (RFC 9596 §2) is a media type too, so the
// COSE routes use the same rule.
func TypIs(typ, mediaType string) bool {
	return jws.Header{"typ": typ}.TypIs(mediaType)
}

// coseTyp returns the typ of the vc+cose token, the base64 of a COSE_Sign1.
// It decodes the base64 only as far as the end of the protected header, as
// the JWS route decodes only the header segment, so a presentation carrying
// many large credentials is not decoded twice over (once here, once by the
// credential's parser). A token that does not start as a COSE_Sign1 with a
// definite-length protected bstr, or ends inside it, is decoded whole and
// parsed, so its error is the parser's.
func coseTyp(token string) (string, error) {
	head, err := decodeCOSETokenPrefix(token, cose.ProtectedHeadLen)
	if err != nil {
		return "", err
	}
	if end, ok := cose.ProtectedEnd(head); ok {
		prefix, err := decodeCOSETokenPrefix(token, end)
		if err != nil {
			return "", err
		}
		if len(prefix) >= end {
			p, err := cose.ReadProtected(prefix)
			if err != nil {
				return "", fmt.Errorf("invalid COSE_Sign1: %w", err)
			}
			return p.Typ, nil
		}
	}
	raw, err := DecodeCOSEToken(token)
	if err != nil {
		return "", err
	}
	msg, err := cose.Parse1(raw)
	if err != nil {
		return "", fmt.Errorf("invalid COSE_Sign1: %w", err)
	}
	return msg.Protected.Typ, nil
}

// decodeCOSETokenPrefix decodes the whole base64 quanta of token that hold
// its first n bytes, by DecodeCOSEToken's rules, or all of token when they
// reach its end.
func decodeCOSETokenPrefix(token string, n int) ([]byte, error) {
	if n >= len(token)/4*3 {
		return DecodeCOSEToken(token)
	}
	chars := (n + 2) / 3 * 4
	return DecodeCOSEToken(token[:chars])
}

// DecodeCOSEToken decodes the base64 of a data:application/vc+cose;base64,
// URL (RFC 2397, the base64 of RFC 2045 §6.8, padded). It allows one
// spelling: no line breaks, which encoding/base64 would skip, and no set pad
// bits.
func DecodeCOSEToken(token string) ([]byte, error) {
	if strings.ContainsAny(token, "\r\n") {
		return nil, fmt.Errorf("COSE envelope base64 holds a line break")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(token)
	if err != nil {
		return nil, fmt.Errorf("COSE envelope base64: %w", err)
	}
	return raw, nil
}

// isOnlyEnvelopedType reports whether v is EnvelopedVerifiableCredential alone,
// written as a string or as a one-element array.
func isOnlyEnvelopedType(v interface{}) bool {
	switch t := v.(type) {
	case string:
		return t == TypeEnvelopedVC
	case []interface{}:
		return len(t) == 1 && t[0] == TypeEnvelopedVC
	case []string:
		return len(t) == 1 && t[0] == TypeEnvelopedVC
	}
	return false
}
