// Package rsajws verifies an RSA JWS signature with the PSS salt rule its
// caller names.
package rsajws

import (
	stdcrypto "crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
)

// Verify checks sig over signingInput under alg and, for PS256/384/512, pss.
func Verify(alg string, pub *rsa.PublicKey, signingInput, sig []byte, pss *rsa.PSSOptions) error {
	if pub == nil {
		return fmt.Errorf("nil RSA public key")
	}
	switch alg {
	case "RS256":
		h := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(pub, stdcrypto.SHA256, h[:], sig)
	case "PS256":
		h := sha256.Sum256(signingInput)
		return rsa.VerifyPSS(pub, stdcrypto.SHA256, h[:], sig, pss)
	case "RS384":
		h := sha512.Sum384(signingInput)
		return rsa.VerifyPKCS1v15(pub, stdcrypto.SHA384, h[:], sig)
	case "PS384":
		h := sha512.Sum384(signingInput)
		return rsa.VerifyPSS(pub, stdcrypto.SHA384, h[:], sig, pss)
	case "RS512":
		h := sha512.Sum512(signingInput)
		return rsa.VerifyPKCS1v15(pub, stdcrypto.SHA512, h[:], sig)
	case "PS512":
		h := sha512.Sum512(signingInput)
		return rsa.VerifyPSS(pub, stdcrypto.SHA512, h[:], sig, pss)
	default:
		return fmt.Errorf("unsupported JWS alg: %s", alg)
	}
}
