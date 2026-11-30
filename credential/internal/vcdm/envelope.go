package vcdm

import (
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// Media types of the enveloped credentials this SDK opens: a credential
// secured with vc-jose-cose as a JWS or as an SD-JWT (VC-JOSE-COSE §6.1.1,
// §6.1.3). VCDM 2.0 §4.13 lets the data: URL name any enveloping scheme;
// vc+cose is one this SDK does not read. They are also the typ values of those
// tokens.
const (
	MediaTypeVCJWT   = "vc+jwt"
	MediaTypeVCSDJWT = "vc+sd-jwt"
)

// TypeEnvelopedVC is the type VCDM 2.0 §4.13 gives an enveloped credential.
const TypeEnvelopedVC = "EnvelopedVerifiableCredential"

// EnvelopedDataURL is the id of an enveloped credential: the token in a data:
// URL whose media type is mediaType (MediaTypeVCJWT or MediaTypeVCSDJWT). It
// is the form CutEnvelopedDataURL reads back, so the rule has one place.
func EnvelopedDataURL(mediaType, token string) string {
	return "data:application/" + mediaType + "," + token
}

// CutEnvelopedDataURL splits the id of an enveloped credential,
// data:application/vc+jwt,<token> or data:application/vc+sd-jwt,<token>, into
// its media type and token. The scheme (RFC 3986 §3.1) and the media type
// (RFC 2045 §5.1) match in any case; the token is returned as written and may
// be empty. ok is false for any other id, including the RFC 2397 forms a JWS
// never needs: ";base64", media type parameters and a percent-encoded token.
func CutEnvelopedDataURL(id string) (mediaType, token string, ok bool) {
	for _, mt := range []string{MediaTypeVCJWT, MediaTypeVCSDJWT} {
		prefix := EnvelopedDataURL(mt, "")
		if len(id) >= len(prefix) && strings.EqualFold(id[:len(prefix)], prefix) {
			return mt, id[len(prefix):], true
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
//     under a vc+sd-jwt label or the reverse.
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
		return "", fmt.Errorf("enveloped credential id must be a data: URL with media type application/%s or application/%s",
			MediaTypeVCJWT, MediaTypeVCSDJWT)
	}
	if token == "" {
		return "", fmt.Errorf("enveloped credential id is a data: URL with no token")
	}
	headerSeg, _, _ := strings.Cut(token, ".")
	header, err := jwtutil.DecodeHeaderSegment(headerSeg)
	if err != nil {
		return "", fmt.Errorf("enveloped credential token: invalid header: %w", err)
	}
	if !jws.Header(header).TypIs(mediaType) {
		return "", fmt.Errorf("enveloped credential token typ is not application/%s, the media type its data: URL names", mediaType)
	}
	return token, nil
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
