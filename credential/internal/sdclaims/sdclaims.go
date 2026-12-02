// Package sdclaims holds the rules on which claims of an SD-JWT payload may
// be concealed, for the credential (vc+sd-jwt) and presentation (vp+sd-jwt)
// paths, so both apply one copy. Each path passes its own list of claims a
// verifier decides on.
package sdclaims

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/common/sdjwt"
)

// VCJOSECOSEClaims are the properties vc-jose-cose (W3C REC 2026-10-13)
// §3.2.1 and §3.2.2 name as "necessary for the validation and verification"
// of a credential or presentation secured with SD-JWT, which "SHOULD NOT be
// selectively disclosable".
var VCJOSECOSEClaims = []string{"@context", "type", "credentialStatus", "credentialSchema", "relatedResource"}

// SecurityCriticalClaims are the JWT claims RFC 9901 §9.7 lists as ones an
// Issuer MUST NOT make selectively disclosable when they are security
// critical; the list is not closed.
var SecurityCriticalClaims = []string{"iss", "aud", "exp", "nbf", "cnf"}

// HashAlg is the hash algorithm an SD-JWT payload names in _sd_alg, sha-256
// when it names none (RFC 9901 §4.1.1).
func HashAlg(payload map[string]interface{}) string {
	if v, ok := payload["_sd_alg"].(string); ok {
		return v
	}
	return sdjwt.DefaultHashAlgorithm
}

// RequireSigned refuses a token whose reconstruction introduced one of claims:
// a disclosure carried it, so its value is under the holder's control and not
// the signer's. A disclosed name that differs from one of claims only by case
// is refused too, since encoding/json matches struct fields case-insensitively
// and a consumer would read it as that claim. vc and vp must not be present at
// all (vc-jose-cose §1.1.2.1), in any case.
func RequireSigned(signed, reconstructed map[string]interface{}, claims []string) error {
	added := make([]string, 0, len(reconstructed))
	for k := range reconstructed {
		if _, ok := signed[k]; !ok {
			added = append(added, k)
		}
	}
	sort.Strings(added) // the same input fails with the same error
	for _, k := range added {
		if strings.EqualFold(k, "vc") || strings.EqualFold(k, "vp") {
			return fmt.Errorf("%.64q was selectively disclosed; the JWT claim names vc and vp must not be present", k)
		}
		for _, claim := range claims {
			switch {
			case k == claim:
				return fmt.Errorf(
					"%q was selectively disclosed; a verifier decides on it, so it must be part of the signed payload",
					claim)
			case strings.EqualFold(k, claim):
				return fmt.Errorf("disclosed claim %.64q differs from %q only by case; a consumer may read it as %s", k, claim, claim)
			}
		}
	}
	return nil
}

// RequireNotConcealed refuses a payload in which one of claims holds
// concealed parts (an _sd array or a {"...": digest} array element), at any
// depth. Concealed aud array entries are allowed, as RFC 9901 §9.7 lets an
// issuer make them disclosable. Run it before reconstruction, which removes
// the evidence.
func RequireNotConcealed(m map[string]interface{}, claims []string) error {
	for _, name := range claims {
		v, ok := m[name]
		if !ok {
			continue
		}
		if name == "aud" {
			v = audWithoutEntryPlaceholders(v)
		}
		if CarriesMachinery(v) {
			return fmt.Errorf("selective disclosure is not permitted inside %q; a verifier decides on it, so all of it must be part of the signed payload", name)
		}
	}
	return nil
}

// audWithoutEntryPlaceholders drops the {"...": digest} entries of an aud
// array, which RFC 9901 §9.7 lets an issuer conceal; anything else stays to
// be checked, an aud object with _sd included.
func audWithoutEntryPlaceholders(v interface{}) interface{} {
	arr, ok := v.([]interface{})
	if !ok {
		return v
	}
	out := make([]interface{}, 0, len(arr))
	for _, el := range arr {
		if m, ok := el.(map[string]interface{}); ok && len(m) == 1 {
			if _, ok := m["..."]; ok {
				continue
			}
		}
		out = append(out, el)
	}
	return out
}

// CarriesMachinery reports whether value holds anything the SD-JWT layer puts
// in a payload, at any depth: an _sd digest array, or the {"...": digest}
// placeholder that stands for a withheld array element.
//
// The placeholder is only looked for inside arrays, which is the only place
// RFC 9901 §4.2.4.2 defines it and the only place reconstruction acts on it.
// A map value of that shape elsewhere reconstructs to nothing, so it is not
// machinery to refuse.
func CarriesMachinery(value interface{}) bool {
	switch v := value.(type) {
	case map[string]interface{}:
		if _, ok := v["_sd"]; ok {
			return true
		}
		for _, child := range v {
			if CarriesMachinery(child) {
				return true
			}
		}
	case []interface{}:
		for _, child := range v {
			if elem, ok := child.(map[string]interface{}); ok && len(elem) == 1 {
				if _, ok := elem["..."]; ok {
					return true
				}
			}
			if CarriesMachinery(child) {
				return true
			}
		}
	}
	return false
}
