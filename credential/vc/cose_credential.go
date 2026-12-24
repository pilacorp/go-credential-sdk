package vc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/coseenv"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"golang.org/x/sync/errgroup"
)

// COSECredential implements W3C VC 2.0 Securing Verifiable Credentials using
// COSE (vc-jose-cose). The unsecured Verifiable Credential is the unencoded
// COSE_Sign1 payload (JSON bytes), and the protected header carries
// typ: "application/vc+cose" and the CWT Claims header (label 15, RFC 9597).
// iss, exp, nbf and iat are read from that header only; members of those
// names in the payload are credential data.
type COSECredential struct {
	keptLoader
	// env is the signed message, or the payload to sign until it is signed,
	// with the one decode of that payload every check reads. ExtractField
	// hands out copies of its values only.
	env        coseenv.Message
	signingKey jwt.SigningKey // Verification method; zero for a parsed credential
}

// credentialCOSE is the vc+cose profile (vc-jose-cose §3.3.1): an issuer
// signs it under assertionMethod.
var credentialCOSE = coseenv.Profile{
	Kind:        "credential",
	MediaType:   TypeVCCOSE,
	ContentType: "application/vc",
	Purpose:     signerkey.AssertionMethod,
}

var _ Credential = (*COSECredential)(nil)

// Media types for COSE-secured credentials per vc-jose-cose.
const (
	TypeVCCOSE = vcdm.MediaTypeVCCOSE
	// TypeCOSE is what GetType reports for a credential secured with COSE.
	TypeCOSE = "COSE"
)

// NewCOSECredential creates a new Verifiable Credential secured with COSE per
// W3C vc-jose-cose §3.3.1. The credential is not signed until AddProofByProvider
// is called. The payload is the credential as built, encoded once: the
// credential keeps those bytes and a decode of them, not the maps the caller
// passed. The signing time goes in the CWT Claims header as iat when
// AddProofByProvider signs.
//
// The credential is expanded as JSON-LD, so a context the SDK does not bundle
// needs WithContextLoader.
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
	kept := keptLoader{options.contextLoader}
	jsonld := options.pinToSign()
	if err := requireConformingCOSE(CredentialData(vcMap), true, jsonld); err != nil {
		return nil, err
	}

	payloadJSON, err := json.Marshal(vcMap)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal payload: %w", err)
	}

	// The parser's rules run on the bytes that will be signed before the DID
	// is resolved, as joseenv.Seal does for vc+jwt: a payload the parser
	// refuses, a vc or vp claim among the caller's fields included, is
	// refused here rather than signed.
	placeholder, err := credentialCOSE.Placeholder(options.verificationMethodKey, payloadJSON)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseCOSECredential(placeholder)
	if err != nil {
		return nil, fmt.Errorf("the SDK cannot parse back this credential: %w", err)
	}

	signingKey, err := jwt.ResolveJOSESigningKey(context.Background(), vcc.Issuer,
		credentialCOSE.Purpose.String(), options.verificationMethodKey, options.resolver)
	if err != nil {
		return nil, err
	}

	c := &COSECredential{
		keptLoader: kept,
		env:        parsed.env.Unsigned(),
		signingKey: signingKey,
	}
	return c, c.executeOptions(opts...)
}

// ParseCOSECredential parses a COSE_Sign1 credential. The input is raw
// CBOR bytes (CBOR tag 18). Input it cannot parse returns a nil
// *COSECredential; when a check an option asks for fails, the parsed credential
// comes back with the error, as from every other parser in this package.
func ParseCOSECredential(data []byte, opts ...CredentialOpt) (*COSECredential, error) {
	options, err := checkOptions(opts, optrules.Verify, optrules.COSE)
	if err != nil {
		return nil, err
	}
	env, err := credentialCOSE.Open(data)
	if err != nil {
		return nil, err
	}

	if err := requireJOSECredential(CredentialData(env.Document())); err != nil {
		return nil, err
	}

	c := &COSECredential{keptLoader: keptLoader{options.contextLoader}, env: env}

	return c, c.executeOptions(opts...)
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
	if err := refuseOverwrite(string(c.env.Bytes()), o); err != nil {
		return err
	}
	// Signing does not change the payload, so the caller's checks run on what
	// will be signed, before the signer does, as on vc+jwt.
	if err := c.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}

	env, err := credentialCOSE.Seal(c.env.Payload(), c.signingKey, signerProvider)
	if err != nil {
		return err
	}
	c.env = env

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
	if !c.env.Signed() {
		return fmt.Errorf("credential must be signed before verifying")
	}
	return c.executeOptions(append(c.with(opts), WithVerifyProof())...)
}

// Serialize returns a copy of the full COSE_Sign1 bytes, so changing it does
// not change what Hash and Verify read.
func (c *COSECredential) Serialize() (any, error) {
	if !c.env.Signed() {
		return nil, fmt.Errorf("credential must be signed before serializing")
	}
	return bytes.Clone(c.env.Bytes()), nil
}

// Hash returns SHA-256 of the full COSE_Sign1 bytes, hex-encoded.
func (c *COSECredential) Hash() (string, error) {
	if !c.env.Signed() {
		return "", fmt.Errorf("credential must be signed before hashing")
	}
	h := sha256.Sum256(c.env.Bytes())
	return hex.EncodeToString(h[:]), nil
}

// GetContents returns a copy of the payload as signed, or as it will be
// signed before AddProofByProvider.
func (c *COSECredential) GetContents() ([]byte, error) {
	return bytes.Clone(c.env.Payload()), nil
}

func (c *COSECredential) GetType() string {
	return TypeCOSE
}

// ExtractField returns a copy of the payload value at path: changing it
// changes neither GetContents nor what Verify decides.
func (c *COSECredential) ExtractField(path string) any {
	return c.env.Field(path)
}

func (c *COSECredential) executeOptions(opts ...CredentialOpt) error {
	options := getOptions(opts...)
	jsonld := options.pinJSONLD()
	doc := CredentialData(c.env.Document())

	if options.isCheckRevocation && !options.isVerifyProof {
		return fmt.Errorf("credential verification failed: WithCheckRevocation requires WithVerifyProof — the credential's proof must be verified before fetching its status list")
	}

	g := &errgroup.Group{}

	if options.isValidateSchema {
		g.Go(func() error {
			if err := validateCredential(doc, options); err != nil {
				return fmt.Errorf("validate credential: %w", err)
			}
			return nil
		})
	}

	if options.isVerifyProof {
		g.Go(func() error {
			if err := c.env.Verify(options.resolver); err != nil {
				return fmt.Errorf("verify proof: %w", err)
			}
			// exp and nbf of the CWT Claims header bound the signature, not
			// the credential, so they belong to this check and not to the
			// optional expiry check on validFrom/validUntil.
			if err := c.env.CheckSignatureTime(options.leeway); err != nil {
				return fmt.Errorf("verify proof: %w", err)
			}
			if err := c.env.CheckAudience(options.expectedAudience); err != nil {
				return fmt.Errorf("verify proof: %w", err)
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return fmt.Errorf("credential verification failed: %w", err)
	}
	// VC-JOSE-COSE §5.4, after the signature as on vc+jwt: expansion may
	// ask the loader for a context.
	if options.verifiesConformance() {
		if err := requireConformingCOSE(doc, false, jsonld); err != nil {
			return fmt.Errorf("credential verification failed: %w", err)
		}
		if err := options.relatedDigests(doc).CheckContexts(jsonld); err != nil {
			return fmt.Errorf("credential verification failed: %w", err)
		}
	}

	// Revocation check runs after the proof is verified, as on the JOSE path:
	// an unsigned or forged credential must not trigger a GET to the
	// statusListCredential URL the attacker chose.
	if options.isCheckRevocation {
		if err := checkRevocation(doc, options); err != nil {
			return fmt.Errorf("credential verification failed: check revocation: %w", err)
		}
	}

	if options.isCheckExpiration {
		if err := checkExpiration(doc, options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
	}

	return nil
}
