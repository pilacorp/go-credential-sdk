package jwt

import (
	"context"
	"crypto/ecdsa"
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/joseadapter"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
	"github.com/pilacorp/go-credential-sdk/jose"
	"github.com/pilacorp/go-credential-sdk/jose/jws"
)

// SigningKey is the verification method a JWT is issued under: the kid and alg
// its header carries, and the public key a fresh signature must verify against.
// The zero value is a token that was parsed rather than built; Accept refuses
// it, because there is no key to check the signature against.
type SigningKey struct {
	ID        string
	Alg       string
	PublicKey *ecdsa.PublicKey
}

// ResolveSigningKey resolves the verification method to sign a VC-JWT 1.1 with —
// the pinned one, or by default verificationmethod.SelectDefaultSigningVM — and
// derives the JOSE alg from the key it holds. A pinnedKey that is the full URL
// of a key of another DID returns that key; Verify refuses a token of did signed
// with it unless the document of did lists that key for purpose.
func ResolveSigningKey(ctx context.Context, did, purpose, pinnedKey string, resolver verificationmethod.ResolverProvider) (SigningKey, error) {
	vm, kid, err := verificationmethod.ResolveSigningVM(ctx, did, purpose, pinnedKey, resolver)
	if err != nil {
		return SigningKey{}, fmt.Errorf("resolve verification method: %w", err)
	}
	return signingKeyOf(vm, kid)
}

// ResolveJOSESigningKey is ResolveSigningKey for the JOSE and COSE formats of
// VC-JOSE-COSE: without a pinned key it takes
// verificationmethod.SelectDefaultJOSESigningVM. It too returns the key of
// another DID when pinnedKey names one. A key that is not one of did's own
// "did:...#fragment" keys must be a JsonWebKey (verificationmethod.ResolveJOSESigningVM).
func ResolveJOSESigningKey(ctx context.Context, did, purpose, pinnedKey string, resolver verificationmethod.ResolverProvider) (SigningKey, error) {
	vm, kid, err := verificationmethod.ResolveJOSESigningVM(ctx, did, purpose, pinnedKey, resolver)
	if err != nil {
		return SigningKey{}, fmt.Errorf("resolve verification method: %w", err)
	}
	return signingKeyOf(vm, kid)
}

// signingKeyOf reads the key of vm and the alg it signs with.
func signingKeyOf(vm *verificationmethod.VerificationMethodEntry, kid string) (SigningKey, error) {
	kind, ok := verificationmethod.VMKeyKind(vm)
	if !ok {
		return SigningKey{}, fmt.Errorf("verification method %q has an unrecognized key type", errtext.Clip(kid))
	}
	alg, err := AlgForKeyKind(kind)
	if err != nil {
		return SigningKey{}, fmt.Errorf("verification method %q: %w", errtext.Clip(kid), err)
	}
	pub, err := verificationmethod.ECPubFromVM(vm)
	if err != nil {
		return SigningKey{}, fmt.Errorf("verification method %q: %w", errtext.Clip(kid), err)
	}
	return SigningKey{ID: kid, Alg: alg, PublicKey: pub}, nil
}

// requireBound refuses a key with no verification method: a parsed token has
// none to hold a new signature to, so it cannot be signed again.
func (k SigningKey) requireBound() error {
	return signerkey.RequireBound(k.PublicKey)
}

// Accept checks a raw signature over signingInput against the key and returns
// it base64url-encoded for the token. A signer that does not hold the key still
// produces a well-formed signature, which would otherwise fail only at the
// verifier. It runs jose/jws.Verify on the finished token with k.Alg as the
// only allowed alg, so it also refuses what a verifier would refuse in the
// header: another alg, crit, or a header over 64 KiB.
//
// A zero SigningKey (a parsed token) refuses: without a key the check cannot
// run, and skipping it would accept any signature silently. Build the token
// with New* to sign it.
func (k SigningKey) Accept(signingInput string, signature []byte) (string, error) {
	var encoded string
	_, err := signerkey.Accept("JWS", k.PublicKey, signature, func(sig []byte) error {
		encoded = jose.EncodeSegment(sig)
		if _, _, err := jws.Verify(signingInput+"."+encoded, k.PublicKey, []string{k.Alg}); err != nil {
			return fmt.Errorf("the signature does not verify against verification method %q: it was made by another key or over data other than the signing input — to sign with another key, pass WithVerificationMethodKey to NewJWTCredential / NewJWTPresentation: %w", errtext.Clip(k.ID), err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return encoded, nil
}

// Sign signs signingInput with sp under the key's alg and returns the
// base64url signature for the token, after Accept has checked it against the
// key. A zero SigningKey (a parsed token) refuses before sp is called.
func (k SigningKey) Sign(signingInput string, sp signer.SignerProvider) (string, error) {
	if err := k.requireBound(); err != nil {
		return "", err
	}
	// The adapter wraps the SignerProvider (which signs a digest) as a
	// jws.Signer (which signs the signing input).
	jwsSigner, err := joseadapter.NewSigner(k.Alg, sp)
	if err != nil {
		return "", fmt.Errorf("failed to create JWS signer: %w", err)
	}
	raw, err := jwsSigner.Sign(context.Background(), []byte(signingInput))
	if err != nil {
		return "", fmt.Errorf("failed to sign signing input: %w", err)
	}
	return k.Accept(signingInput, raw)
}
