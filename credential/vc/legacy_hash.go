package vc

import (
	"encoding/hex"
	"fmt"
	"reflect"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/legacydoc"
)

// LegacyHash returns the Hash() SDK v1.15.1 and earlier gave c, for finding a
// record stored under it. Hash changed for some JSON-LD credentials when the
// SDK moved to JSON-LD 1.1 (README "Upgrading from piprate/json-gold"); a token
// has the same value under both.
//
// Look a record up by Hash first and by LegacyHash when that fails or finds nothing, and
// store new records under Hash. A match finds a record and proves nothing about
// the credential: LegacyHash leaves out what those releases left out, such as
// an @json array, so two credentials can share one. A hex credential whose
// type lacks VerifiableCredential under the bare VC 2.0 or 1.1 context keeps
// only its id and type, and not its proof: changing its subject, issuer, dates
// or the members of its proof leaves LegacyHash as it was. Verify
// decides, and it refuses some of the credentials whose Hash changed.
//
// The time taken grows with the square of the values one property holds, so a
// credential of more than 10,000 values is refused. Pass
// limits with a lower MaxValues, as for WithJSONLDLimits, when your
// credentials are smaller.
//
// It loads the contexts the credential names as Hash does, with the same loader;
// the godoc of Hash says what to check first.
//
// c must be a credential of this package: a type of your own that wraps one is
// refused, since its Hash may be the new value.
//
// One older value is out of reach: SDK v1.10.0 and earlier hashed a credential
// with a multibase proofValue, such as ecdsa-sd-2023, another way when it holds
// a number, a boolean, some @json values, an undefined type or a relative id.
// For those LegacyHash answers as v1.11.0 to v1.15.1 did, which is an error for
// the last two. A credential whose old form, proof included, holds no
// statement has the same value as every other such one, so LegacyHash refuses
// it with ErrEmptyCanonicalForm, where older releases returned that value.
//
// It serves only documents and records of SDK v1.15.1 and earlier, and is
// removed together with WithLegacyDocuments in a later minor release.
func LegacyHash(c Credential, limits ...processor.JSONLDLimits) (string, error) {
	if c == nil || reflect.ValueOf(c).Kind() == reflect.Pointer && reflect.ValueOf(c).IsNil() {
		return "", fmt.Errorf("credential is nil")
	}
	switch v := c.(type) {
	case *ECDSASDCredential:
		return LegacyHash(v.base, limits...)
	case *JSONCredential:
		if v.credentialData["proof"] == nil {
			return "", fmt.Errorf("credential must have proof before hashing")
		}
		jsonld := v.jsonld()
		switch len(limits) {
		case 0:
		case 1:
			jsonld.JSONLDLimits = limits[0]
		default:
			return "", fmt.Errorf("legacy hash: pass at most one JSONLDLimits, got %d", len(limits))
		}
		digest, err := legacydoc.LegacyDigest((*jsonmap.JSONMap)(&v.credentialData), jsonld)
		if err != nil {
			return "", fmt.Errorf("failed to canonicalize credential: %w", err)
		}
		return hex.EncodeToString(digest), nil
	case *JWTCredential, *JOSECredential, *COSECredential:
		return c.Hash()
	default:
		return "", fmt.Errorf("legacy hash: %T is not a credential type of this SDK; pass the credential it wraps", c)
	}
}
