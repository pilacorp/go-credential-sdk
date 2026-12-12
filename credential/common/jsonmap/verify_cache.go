package jsonmap

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/nquads"
)

// digestCache lazily computes and caches canonicalization results for a single
// JSONMap, so that verifying N proofs over the same body pays the
// canonicalization cost once per distinct canonical form rather than once per
// proof.
//
// Every method is nil-receiver-safe: a nil cache computes fresh from the
// JSONMap without storing, so callers always go through the cache method —
// no wrapper functions or if-nil branches at the call site.
//
// The cache is not safe for concurrent use: it is scoped to a single
// VerifyProof call which runs the loop sequentially.
type digestCache struct {
	// bodyWithoutProof result: deep copy of the document without proof.
	bodyNoProof    map[string]interface{}
	bodyNoProofErr error
	bodyNoProofOK  bool

	// RDFC-1.0 N-Quads of the body without proof. ecdsa-rdfc-2019 and
	// EcdsaSecp256k1Signature2019 hash them; ecdsa-sd-2023 relabels them. One
	// result serves every proof of either kind.
	bodyNQuads    []string
	bodyNQuadsErr error
	bodyNQuadsOK  bool

	// SHA-256 of the joined N-Quads, for the rdfc and secp256k1 suites.
	bodyDigest    []byte
	bodyDigestErr error
	bodyDigestOK  bool

	// Digests a legacy hex proof is checked against, indexed by lossy: the
	// standard canonical form (CanonicalizeDocumentLossless) at 0, the lossy
	// one SDK v1.15.1 and earlier hashed (LegacyCanonicalizeDocument) at 1.
	hexDigest    [2][]byte
	hexDigestErr [2]error
	hexDigestOK  [2]bool

	// limits bounds the JSON-LD work of each canonicalization.
	limits processor.JSONLDLimits
	// lossyLegacyHex is WithLossyLegacyHex.
	lossyLegacyHex bool
	// legacyForm is WithLegacyCanonicalForm.
	legacyForm bool
	// oldForm makes this cache canonicalize the body and the proof
	// configuration as SDK v1.11.0 to v1.15.1 did. Only the view legacyView
	// returns sets it.
	oldForm bool
	legacy  *digestCache

	// misses counts the canonical forms this cache computed. Tests use it to
	// check that a proof set reuses them.
	misses int
}

// documentDigest returns SHA-256 of the canonical body, with the errors of
// JSONMap.DocumentDigest. A nil receiver computes fresh without storing.
func (c *digestCache) documentDigest(m *JSONMap) ([]byte, error) {
	if c == nil {
		return m.DocumentDigest()
	}
	if !c.bodyDigestOK {
		c.bodyDigest, c.bodyDigestErr = c.computeDocumentDigest(m)
		c.bodyDigestOK = true
	}
	return c.bodyDigest, c.bodyDigestErr
}

func (c *digestCache) computeDocumentDigest(m *JSONMap) ([]byte, error) {
	body, err := c.bodyWithoutProof(m)
	if err != nil {
		return nil, err
	}
	if c.oldForm {
		canonical, err := processor.LegacyCanonicalize(body, c.limits)
		if err != nil {
			return nil, err
		}
		c.misses++
		digest := sha256.Sum256(canonical)
		return digest[:], nil
	}
	canonical, err := nquads.Join(c.canonicalNQuads(body))
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(canonical)
	return digest[:], nil
}

// canonicalNQuads runs RDFC-1.0 on body the first time and returns the cached
// result, or the cached error, after that. body must be the cache's own
// bodyWithoutProof result.
func (c *digestCache) canonicalNQuads(body map[string]interface{}) ([]string, error) {
	if !c.bodyNQuadsOK {
		c.bodyNQuads, c.bodyNQuadsErr = processor.CanonicalizeNQuads(body, c.limits)
		c.bodyNQuadsOK = true
		if c.bodyNQuadsErr == nil {
			c.misses++
		}
	}
	return c.bodyNQuads, c.bodyNQuadsErr
}

// legacyHexCanonicalize returns the legacy digest over the form the cache's
// lossyLegacyHex picks. A nil receiver computes the standard one fresh without
// storing.
func (c *digestCache) legacyHexCanonicalize(m *JSONMap) ([]byte, error) {
	if c == nil {
		return m.LegacyHexCanonicalize()
	}
	return c.legacyHexDigest(m, c.lossyLegacyHex)
}

// legacyHexDigest returns the legacy digest over the standard canonical form,
// or over the lossy one when lossy is set, caching each result. A nil receiver
// computes fresh without storing.
func (c *digestCache) legacyHexDigest(m *JSONMap, lossy bool) ([]byte, error) {
	if c == nil {
		return m.legacyHexCanonicalize(processor.JSONLDLimits{}, lossy)
	}
	i := 0
	if lossy {
		i = 1
	}
	if !c.hexDigestOK[i] {
		c.hexDigest[i], c.hexDigestErr[i] = m.legacyHexCanonicalize(c.limits, lossy)
		c.hexDigestOK[i] = true
		if c.hexDigestErr[i] == nil {
			c.misses++
		}
	}
	return c.hexDigest[i], c.hexDigestErr[i]
}

// checksLossyHex reports whether a legacy hex proof that does not verify over
// the standard canonical form is checked again over the lossy one
// (WithLossyLegacyHex).
func (c *digestCache) checksLossyHex() bool { return c != nil && c.lossyLegacyHex }

// bodyWithoutProof returns the body-without-proof, caching the result when the
// receiver is non-nil. A nil receiver computes fresh without storing.
func (c *digestCache) bodyWithoutProof(m *JSONMap) (map[string]interface{}, error) {
	if c == nil {
		return m.bodyWithoutProof()
	}
	if !c.bodyNoProofOK {
		c.bodyNoProof, c.bodyNoProofErr = m.bodyWithoutProof()
		c.bodyNoProofOK = true
	}
	return c.bodyNoProof, c.bodyNoProofErr
}

// sdCanonicalizer returns the canon function an ecdsa-sd-2023 proof check
// calls once the proof value has passed its header and parse checks. With a
// cache it shares the N-Quads that documentDigest hashes; a nil receiver
// canonicalizes on each call (the single-proof path).
func (c *digestCache) sdCanonicalizer(m *JSONMap) (func() ([]string, error), error) {
	body, err := c.bodyWithoutProof(m)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return func() ([]string, error) { return processor.CanonicalizeNQuads(body) }, nil
	}
	return func() ([]string, error) { return c.canonicalNQuads(body) }, nil
}

// legacyView returns a cache, kept for the rest of the call, whose
// ecdsaHashData builds the hashData SDK v1.11.0 to v1.15.1 signed and whose
// legacyHexCanonicalize is the lossy document digest the JsonWebSignature2020
// proofs of v1.8.0 to v1.15.1 signed.
func (c *digestCache) legacyView() *digestCache {
	if c.legacy == nil {
		c.legacy = &digestCache{limits: c.limits, oldForm: true, lossyLegacyHex: true}
	}
	return c.legacy
}

// orLegacyForm runs verify on c and, when WithLegacyCanonicalForm is on and
// that did not verify, once more on legacyView. Only a success of the second
// run changes the answer; otherwise the error names both causes, the standard
// one first and wrapping both, so the caller sees why each check failed. When
// neither check has an error, only a bad signature, it returns (false, nil) as
// the standard check alone does.
func (c *digestCache) orLegacyForm(verify func(*digestCache) (bool, error)) (bool, error) {
	return c.orLegacy(verify, verify)
}

// orLegacy is orLegacyForm for a suite whose old proofs need a check of their
// own: legacy runs on legacyView in place of verify.
func (c *digestCache) orLegacy(verify, legacy func(*digestCache) (bool, error)) (bool, error) {
	ok, err := verify(c)
	if ok || c == nil || !c.legacyForm {
		return ok, err
	}
	lok, lerr := legacy(c.legacyView())
	return eitherCheck(ok, err, lok, lerr)
}

// eitherCheck joins a standard check (ok, err), which did not verify, and a
// second check over an older SDK's form (lok, lerr). Only a success of the
// second changes the answer; otherwise the error names both causes, the
// standard one first and wrapping both. When neither has an error, only a bad
// signature, it returns (false, nil) as the standard check alone does.
func eitherCheck(ok bool, err error, lok bool, lerr error) (bool, error) {
	switch {
	case lok && lerr == nil:
		return true, nil
	case err == nil && lerr == nil:
		// Both only said no: the caller reports a bad signature as it does
		// without the option.
		return false, nil
	case err == nil:
		err = errSignatureMismatch
	case lerr == nil:
		lerr = errSignatureMismatch
	}
	if lerr.Error() == err.Error() {
		return false, err
	}
	return false, fmt.Errorf("%w; checked as an older SDK made it: %w", err, lerr)
}

// errSignatureMismatch stands for a check that returned no error but did not
// verify, when the other check of orLegacy has an error to name.
var errSignatureMismatch = errors.New("signature does not verify")

// jsonldLimits returns the limits of a verification, none for a nil cache.
func (c *digestCache) jsonldLimits() processor.JSONLDLimits {
	if c == nil {
		return processor.JSONLDLimits{}
	}
	return c.limits
}
