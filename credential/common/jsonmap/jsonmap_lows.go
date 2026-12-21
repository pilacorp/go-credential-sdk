package jsonmap

import (
	"bytes"
	"crypto/elliptic"
	"strings"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/ecdsasd"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/jose"
)

// lowSProof returns p with its ECDSA signature folded to low-S
// (signer.LowSSignature), so a proof signed outside the SDK has one form and
// the credential one Hash(), as for the proofs the SDK signs itself (#99 item
// 14). The signature covers the document and proof configuration, not the
// proofValue or jws bytes, so the folded proof verifies as the original did.
// A value it cannot read is left as given for the verifier to refuse.
func lowSProof(p dto.Proof) dto.Proof {
	switch {
	case p.Type == DataIntegrityProof && p.Cryptosuite == ECDSARDFC2019:
		// The suite is defined for P-256 (64-byte r||s) and P-384 (96 bytes).
		if sig, err := verificationmethod.DecodeMultibase(p.ProofValue, ecdsaRDFCMaxSignature); err == nil {
			curve := elliptic.P256()
			if len(sig) == 96 {
				curve = elliptic.P384()
			}
			if low := signer.LowSSignature(curve, sig); !bytes.Equal(low, sig) {
				p.ProofValue = verificationmethod.EncodeMultibaseKey(low)
			}
		}
	case p.Type == DataIntegrityProof && p.Cryptosuite == ECDSASD2023:
		// The issuer key is not known here, so the base signature is left as
		// given (see ecdsasd.LowSProofValue); the ephemeral ones are folded.
		p.ProofValue = ecdsasd.LowSProofValue(p.ProofValue, nil)
	case p.Type == JsonWebSignature2020 || p.Type == EcdsaSecp256k1Signature2019:
		p.JWS = lowSDetachedJWS(p.JWS)
	case p.Type == JwtProof2020:
		if jwt, ok := p.Extra["jwt"].(string); ok {
			if low := lowSJwtProof(jwt); low != jwt {
				extra := make(map[string]interface{}, len(p.Extra))
				for k, v := range p.Extra {
					extra[k] = v
				}
				extra["jwt"] = low
				p.Extra = extra
			}
		}
	}
	return p
}

// lowSJwtProof folds the signature of a JwtProof2020 JWT (ES256K or ES256K-R).
// A 64-byte r||s is folded as is; a 65-byte r||s||v also has its recovery id
// flipped, since its parity follows s, or the key it recovers would no longer
// be the signer's.
func lowSJwtProof(jwt string) string {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return jwt
	}
	hdr, err := decodeJWSHeader(parts[0])
	if err != nil {
		return jwt
	}
	sig, err := jose.DecodeSegment(parts[2])
	if err != nil {
		return jwt
	}
	if alg := hdr["alg"]; alg != "ES256K" && alg != "ES256K-R" {
		return jwt
	}
	var low []byte
	switch len(sig) {
	case 64:
		low = signer.LowSSignature(ethcrypto.S256(), sig)
	case 65:
		// r||s||v. Verify refuses a 65-byte signature, but the fold stays so
		// Hash() of such a credential does not change. The parity of v flips
		// with s; a v outside 0-3 is no recovery id this fold knows, so the
		// signature is left as given.
		if sig[64] > 3 {
			return jwt
		}
		folded := signer.LowSSignature(ethcrypto.S256(), sig[:64])
		if bytes.Equal(folded, sig[:64]) {
			return jwt
		}
		low = append(folded, sig[64]^1)
	default:
		return jwt
	}
	if bytes.Equal(low, sig) {
		return jwt
	}
	return parts[0] + "." + parts[1] + "." + jose.EncodeSegment(low)
}

// lowSDetachedJWS folds the signature of a detached JWS (header..signature)
// whose header names ES256 or ES256K.
func lowSDetachedJWS(jws string) string {
	encHeader, encSig, ok := splitDetachedJWS(jws)
	if !ok {
		return jws
	}
	hdr, err := decodeJWSHeader(encHeader)
	if err != nil {
		return jws
	}
	var curve elliptic.Curve
	switch hdr["alg"] {
	case "ES256":
		curve = elliptic.P256()
	case "ES256K":
		curve = ethcrypto.S256()
	default:
		return jws
	}
	sig, err := jose.DecodeSegment(encSig)
	if err != nil || len(sig) != 64 {
		return jws
	}
	low := signer.LowSSignature(curve, sig)
	if bytes.Equal(low, sig) {
		return jws
	}
	return encHeader + ".." + jose.EncodeSegment(low)
}
