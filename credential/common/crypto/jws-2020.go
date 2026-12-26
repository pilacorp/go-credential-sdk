package crypto

import (
	"crypto/rsa"

	"github.com/pilacorp/go-credential-sdk/credential/internal/rsajws"
)

// VerifyRSAJWS verifies an RSA JWS signature (RFC 7518 §3.3, §3.5):
// RS256/384/512 and PS256/384/512, PSS with a salt as long as the hash.
// JsonWebSignature2020 admits only PS256 of these; jsonmap enforces that.
func VerifyRSAJWS(alg string, pub *rsa.PublicKey, signingInput, sig []byte) error {
	return rsajws.Verify(alg, pub, signingInput, sig, PSSOptions())
}

// PSSOptions fixes the PSS salt to the hash length, as RFC 7518 §3.5 defines
// PS256/384/512 ("The size of the salt value is the same size as the hash
// function output"). nil options would sign with the largest salt the key
// allows and verify any salt length. The signer and the verifier both use it,
// so they cannot drift apart.
func PSSOptions() *rsa.PSSOptions {
	return &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}
}
