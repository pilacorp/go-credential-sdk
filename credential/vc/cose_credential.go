package vc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	coseinternal "github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/joseenv"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"golang.org/x/sync/errgroup"
)

// COSECredential implements W3C VC 2.0 Securing Verifiable Credentials using
// COSE (vc-jose-cose). The unsecured Verifiable Credential is the unencoded
// COSE_Sign1 payload (JSON bytes), and the protected header carries
// typ: "application/vc+cose".
type COSECredential struct {
	raw         []byte                 // Full COSE_Sign1 bytes (nil until signed)
	protected   coseinternal.Protected // raw's protected header, decoded once
	payloadData CredentialData         // Unsecured VC as CredentialData
	payloadJSON []byte                 // JSON encoding of the payload
	signed      bool                   // Whether a signature is attached
	signingKey  jwt.SigningKey         // Verification method; zero for a parsed credential
}

var _ Credential = (*COSECredential)(nil)

// Media types for COSE-secured credentials per vc-jose-cose.
const (
	TypeVCCOSE = "vc+cose"
	// TypeCOSE is what GetType reports for a credential secured with COSE.
	TypeCOSE = "COSE"
)

// NewCOSECredential creates a new Verifiable Credential secured with COSE per
// W3C vc-jose-cose §3.3.1. The credential is not signed until AddProofByProvider
// is called.
func NewCOSECredential(vcc CredentialContents, opts ...CredentialOpt) (*COSECredential, error) {
	options, err := checkOptions(opts, optrules.Build, optrules.COSE)
	if err != nil {
		return nil, err
	}
	if len(vcc.Context) == 0 {
		vcc.Context = []interface{}{credentialsV2Context}
	} else if err := requireV2Context(vcc.Context); err != nil {
		return nil, err
	}

	m, err := serializeCredentialContents(&vcc)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize credential contents: %w", err)
	}

	vcMap := normalizeCredentialData(m)
	if err := requireJOSECredential(CredentialData(vcMap)); err != nil {
		return nil, err
	}

	jwtutil.SetIssuedAt(vcMap, time.Now())

	payloadJSON, err := json.Marshal(vcMap)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal payload: %w", err)
	}

	// The parser's rules run on the bytes that will be signed before the DID
	// is resolved, as joseenv.Seal does for vc+jwt: a payload the parser
	// refuses, a vc or vp claim among the caller's fields included, is
	// refused here rather than signed.
	placeholder, err := coseinternal.Placeholder(credentialProtected(coseinternal.AlgES256, options.verificationMethodKey), payloadJSON)
	if err != nil {
		return nil, fmt.Errorf("COSE_Sign1 encoding failed: %w", err)
	}
	if _, err := ParseCOSECredential(placeholder); err != nil {
		return nil, fmt.Errorf("the SDK cannot parse back this credential: %w", err)
	}

	signingKey, err := jwt.ResolveSigningKey(context.Background(), vcc.Issuer,
		"assertionMethod", options.verificationMethodKey, options.resolver)
	if err != nil {
		return nil, err
	}

	c := &COSECredential{
		payloadData: CredentialData(vcMap),
		payloadJSON: payloadJSON,
		signingKey:  signingKey,
	}
	return c, c.executeOptions(opts...)
}

// credentialProtected is the protected header of a vc+cose message
// (VC-JOSE-COSE §3.3.1): the key's algorithm and ID, content type and typ.
func credentialProtected(alg int, kid string) coseinternal.Protected {
	return coseinternal.Protected{
		Alg:         alg,
		ContentType: "application/vc",
		Kid:         kid,
		Typ:         "application/" + TypeVCCOSE,
	}
}

// ParseCOSECredential parses a COSE_Sign1 credential. The input is raw
// CBOR bytes (CBOR tag 18). Input it cannot parse returns a nil
// *COSECredential; when a check an option asks for fails, the parsed credential
// comes back with the error, as from every other parser in this package.
func ParseCOSECredential(data []byte, opts ...CredentialOpt) (*COSECredential, error) {
	if _, err := checkOptions(opts, optrules.Verify, optrules.COSE); err != nil {
		return nil, err
	}
	if !coseinternal.IsCOSESign1(data) {
		return nil, fmt.Errorf("input is not a COSE_Sign1 message")
	}

	prot, payload, _, err := coseinternal.Parse1(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse COSE_Sign1: %w", err)
	}

	// Check the typ header names a vc+cose credential.
	if !isCOSECredentialTyp(prot.Typ) {
		return nil, fmt.Errorf("invalid COSE typ for credential: got %.64q, want %q",
			prot.Typ, "application/"+TypeVCCOSE)
	}

	// The rules jose/jws.Verify reads a JWT payload by: no duplicate member,
	// valid UTF-8, bounded depth.
	payloadMap, err := jwtutil.DecodeJSONObject(payload)
	if err != nil {
		return nil, fmt.Errorf("COSE payload is not valid JSON: %w", err)
	}

	// Same validation as JOSE: no vc/vp claims, must be a VC 2.0 document.
	if err := joseenv.RefuseVCVPClaims(payloadMap); err != nil {
		return nil, err
	}

	if err := requireJOSECredential(CredentialData(payloadMap)); err != nil {
		return nil, err
	}

	c := &COSECredential{
		raw:         append([]byte(nil), data...),
		protected:   prot,
		payloadData: CredentialData(payloadMap),
		payloadJSON: payload,
		signed:      true,
	}

	return c, c.executeOptions(opts...)
}

// isCOSECredentialTyp reports whether typ names a COSE-secured credential.
func isCOSECredentialTyp(typ string) bool {
	return vcdm.TypIs(typ, TypeVCCOSE)
}

// AddProof signs the credential with a private key hex string.
// Deprecated: prefer AddProofByProvider.
func (c *COSECredential) AddProof(priv string, opts ...CredentialOpt) error {
	defaultSigner, err := signer.NewDefaultProvider(priv)
	if err != nil {
		return fmt.Errorf("failed to create default signer: %w", err)
	}
	return c.AddProofByProvider(defaultSigner, opts...)
}

// AddProofByProvider signs the credential using COSE_Sign1 with the given
// signer provider. The signer receives a SHA-256 digest (of the COSE
// Sig_structure) and returns 64- or 65-byte r||s.
func (c *COSECredential) AddProofByProvider(signerProvider signer.SignerProvider, opts ...CredentialOpt) error {
	if signerProvider == nil {
		return fmt.Errorf("signer provider cannot be nil")
	}

	o, err := checkOptions(opts, optrules.Sign, optrules.COSE)
	if err != nil {
		return err
	}
	if c.signingKey.PublicKey == nil {
		return fmt.Errorf(
			"no verification method is bound: the credential was parsed, not built — use NewCOSECredential to sign it")
	}
	if err := refuseOverwrite(string(c.raw), o); err != nil {
		return err
	}
	// Signing does not change the payload, so the caller's checks run on what
	// will be signed, before the signer does, as on vc+jwt.
	if err := c.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}

	coseAlg, err := coseinternal.COSEAlgForJOSE(c.signingKey.Alg)
	if err != nil {
		return err
	}

	prot := credentialProtected(coseAlg, c.signingKey.ID)

	signFn := func(digest []byte) ([]byte, error) {
		raw, err := signerProvider.Sign(digest)
		if err != nil {
			return nil, err
		}
		sig := jwtutil.TrimRecoveryByte(raw)
		return signer.LowSSignature(c.signingKey.PublicKey.Curve, sig), nil
	}

	coseBytes, err := coseinternal.Sign1(prot, c.payloadJSON, signFn)
	if err != nil {
		return fmt.Errorf("COSE_Sign1 signing failed: %w", err)
	}

	// Verify the signature against the signing key's public key to catch
	// signer/key mismatches early, as jwt.SigningKey.Accept does for JOSE.
	if _, _, verr := coseinternal.Verify1(coseBytes, c.signingKey.PublicKey, []int{coseAlg}); verr != nil {
		return fmt.Errorf("the signature does not verify against verification method %q: %w",
			errtext.Clip(c.signingKey.ID), verr)
	}

	c.raw = coseBytes
	c.protected = prot
	c.signed = true

	return nil
}

// AddCustomProof is not supported for COSE credentials: there is no signing
// input to hand out (see GetSigningInput). Sign with AddProofByProvider, whose
// SignerProvider can delegate to an HSM.
func (c *COSECredential) AddCustomProof(proof *dto.Proof, opts ...CredentialOpt) error {
	if _, err := checkOptions(opts, optrules.Attach, optrules.COSE); err != nil {
		return err
	}
	return fmt.Errorf("%w: AddCustomProof is not supported for COSE credentials; use AddProofByProvider", errors.ErrUnsupported)
}

// GetSigningInput returns an error. A COSE_Sign1 signature covers the encoded
// Sig_structure (RFC 9052 §4.4), not the payload, and nothing outside the SDK
// can attach one (AddCustomProof is not supported). Sign with
// AddProofByProvider, whose SignerProvider can delegate to an HSM.
func (c *COSECredential) GetSigningInput() ([]byte, error) {
	return nil, fmt.Errorf("%w: a COSE credential has no signing input to sign outside the SDK; sign it with AddProofByProvider", errors.ErrUnsupported)
}

func (c *COSECredential) Verify(opts ...CredentialOpt) error {
	// Before executeOptions: it checks the proof on another goroutine, where a
	// nil dereference would end the process instead of the caller's call.
	if c == nil {
		return fmt.Errorf("credential is nil")
	}
	if _, err := checkOptions(opts, optrules.Verify, optrules.COSE); err != nil {
		return err
	}
	opts = append(opts, WithVerifyProof())
	return c.executeOptions(opts...)
}

// Serialize returns a copy of the full COSE_Sign1 bytes, so changing it does
// not change what Hash and Verify read.
func (c *COSECredential) Serialize() (any, error) {
	if !c.signed {
		return nil, fmt.Errorf("credential must be signed before serializing")
	}
	return bytes.Clone(c.raw), nil
}

// Hash returns SHA-256 of the full COSE_Sign1 bytes, hex-encoded.
func (c *COSECredential) Hash() (string, error) {
	if !c.signed {
		return "", fmt.Errorf("credential must be signed before hashing")
	}
	h := sha256.Sum256(c.raw)
	return hex.EncodeToString(h[:]), nil
}

func (c *COSECredential) GetContents() ([]byte, error) {
	return json.Marshal(c.payloadData)
}

func (c *COSECredential) GetType() string {
	return TypeCOSE
}

func (c *COSECredential) ExtractField(path string) any {
	return extractFieldFromMap(map[string]interface{}(c.payloadData), path)
}

func (c *COSECredential) executeOptions(opts ...CredentialOpt) error {
	options := getOptions(opts...)

	if options.isCheckRevocation && !options.isVerifyProof {
		return fmt.Errorf("credential verification failed: WithCheckRevocation requires WithVerifyProof — the credential's proof must be verified before fetching its status list")
	}

	g := &errgroup.Group{}

	if options.isValidateSchema {
		g.Go(func() error {
			if err := validateCredential(c.payloadData, options); err != nil {
				return fmt.Errorf("validate credential: %w", err)
			}
			return nil
		})
	}

	if options.isVerifyProof {
		g.Go(func() error {
			if err := c.verifyCOSEProof(options); err != nil {
				return fmt.Errorf("verify proof: %w", err)
			}
			// exp and nbf bound the signature, not the credential, so they
			// belong to this check and not to the optional expiry check on
			// validFrom/validUntil.
			if err := jwtutil.CheckTimeClaims(map[string]interface{}(c.payloadData), options.leeway); err != nil {
				return fmt.Errorf("verify proof: %w", err)
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return fmt.Errorf("credential verification failed: %w", err)
	}

	// Revocation check runs after the proof is verified, as on the JOSE path:
	// an unsigned or forged credential must not trigger a GET to the
	// statusListCredential URL the attacker chose.
	if options.isCheckRevocation {
		if err := checkRevocation(c.payloadData, options); err != nil {
			return fmt.Errorf("credential verification failed: check revocation: %w", err)
		}
	}

	if options.isCheckExpiration {
		if err := checkExpiration(c.payloadData, options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
	}

	return nil
}

func (c *COSECredential) verifyCOSEProof(options *credentialOptions) error {
	if !c.signed || len(c.raw) == 0 {
		return fmt.Errorf("credential is not signed")
	}

	prot := c.protected
	if prot.Kid == "" {
		return fmt.Errorf("COSE protected header has no kid")
	}
	// Refuse an algorithm the SDK does not verify with before resolving any
	// DID, as the JWT route does.
	if _, err := coseinternal.JOSEAlgForCOSE(prot.Alg); err != nil {
		return err
	}

	body, err := jwtutil.DecodeJSONObject(c.payloadJSON)
	if err != nil {
		return fmt.Errorf("invalid payload JSON: %w", err)
	}

	// The route declares the kind; a payload whose type names the other kind,
	// or both, is refused as on the JWT route.
	purpose, err := signerkey.Settle(signerkey.AssertionMethod, fmt.Sprintf("COSE typ %q", prot.Typ), "COSE", body)
	if err != nil {
		return err
	}
	signed := signerkey.Signed{Format: "COSE", Claims: body, Purpose: purpose, Kid: prot.Kid}
	return signerkey.Verify(context.Background(), options.resolver, signed, func(publicKey *ecdsa.PublicKey, alg string) error {
		coseAlg, err := coseinternal.COSEAlgForJOSE(alg)
		if err != nil {
			return err
		}
		_, _, err = coseinternal.Verify1(c.raw, publicKey, []int{coseAlg})
		return err
	})
}
