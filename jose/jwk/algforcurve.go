package jwk

// AlgForCurve returns the JWS alg of a key on the JWK curve crv, and whether
// this SDK has one: ES256 for P-256 (RFC 7518 §3.4) and ES256K for secp256k1
// (RFC 8812 §3.2). crv is the JWK name of the curve (RFC 7518 §6.2.1.1,
// RFC 8812 §3.1), compared exactly as those registries write it.
//
// This is the one place the mapping lives. It was written three times before —
// here, in jose/jws for an ec.Kind, and in didv2 for a did:nda document — and a
// curve added to one but not the others would sign or verify under the wrong
// alg, or be refused where it should not be.
func AlgForCurve(crv string) (string, bool) {
	switch crv {
	case crvP256:
		return algES256, true
	case crvSecp256k1:
		return algES256K, true
	}
	return "", false
}
