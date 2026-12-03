package vp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/cose"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/joseenv"
	"github.com/pilacorp/go-credential-sdk/credential/internal/jwtutil"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
)

// COSEPresentation implements W3C VC 2.0 Securing Verifiable Presentations
// using COSE (vc-jose-cose §3.3.2). The unsecured Verifiable Presentation is
// the unencoded COSE_Sign1 payload (JSON bytes), and the protected header
// carries typ: "application/vp+cose".
type COSEPresentation struct {
	raw         []byte           // Full COSE_Sign1 bytes (nil until signed)
	protected   cose.Protected   // raw's protected header, decoded once
	payloadData PresentationData // Unsecured VP as PresentationData
	payloadJSON []byte           // JSON encoding of the payload
	signed      bool             // Whether a signature is attached
	signingKey  jwt.SigningKey   // Verification method; zero for a parsed presentation
}

var _ Presentation = (*COSEPresentation)(nil)

// Media types for COSE-secured presentations per vc-jose-cose.
const (
	TypeVPCOSE = "vp+cose"
	// TypeCOSE is what GetType reports for a presentation secured with COSE.
	TypeCOSE = "COSE"
)

// NewCOSEPresentation creates a new Verifiable Presentation secured with COSE
// per W3C vc-jose-cose §3.3.2.
func NewCOSEPresentation(vpc PresentationContents, opts ...PresentationOpt) (*COSEPresentation, error) {
	options, err := checkOptions(opts, optrules.Build, optrules.COSE)
	if err != nil {
		return nil, err
	}
	if len(vpc.Context) == 0 {
		vpc.Context = []interface{}{"https://www.w3.org/ns/credentials/v2"}
	}

	payloadData, err := serializePresentationFields(&vpc)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize presentation contents: %w", err)
	}

	// The document is checked before its credentials are carried, as on
	// vp+jwt: a presentation of the wrong type is refused as one.
	if err := requireV2Presentation(payloadData, TypeVPCOSE); err != nil {
		return nil, err
	}
	err = carryCredentials(payloadData, vpc.VerifiableCredentials, func(creds []vc.Credential) ([]interface{}, error) {
		return envelopeCredentials(creds, TypeVPCOSE)
	})
	if err != nil {
		return nil, fmt.Errorf("failed to serialize presentation contents: %w", err)
	}

	maps.Copy(payloadData, challengeDomainClaims(options))

	jwtutil.SetIssuedAt(payloadData, time.Now())

	payloadJSON, err := json.Marshal(payloadData)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal payload: %w", err)
	}

	// The parser's rules run on the bytes that will be signed before the DID
	// is resolved, as joseenv.Seal does for vp+jwt: a payload the parser
	// refuses, a vc or vp claim among the caller's fields included, is
	// refused here rather than signed.
	placeholder, err := cose.Placeholder(presentationProtected(cose.AlgES256, options.verificationMethodKey), payloadJSON)
	if err != nil {
		return nil, fmt.Errorf("COSE_Sign1 encoding failed: %w", err)
	}
	if _, err := ParseCOSEPresentation(placeholder); err != nil {
		return nil, fmt.Errorf("the SDK cannot parse back this presentation: %w", err)
	}

	signingKey, err := jwt.ResolveSigningKey(context.Background(), vpc.Holder,
		"authentication", options.verificationMethodKey, options.resolver)
	if err != nil {
		return nil, err
	}

	p := &COSEPresentation{
		payloadData: payloadData,
		payloadJSON: payloadJSON,
		signingKey:  signingKey,
	}
	return p, p.executeOptions(opts...)
}

// presentationProtected is the protected header of a vp+cose message
// (VC-JOSE-COSE §3.3.2): the key's algorithm and ID, content type and typ.
func presentationProtected(alg int, kid string) cose.Protected {
	return cose.Protected{
		Alg:         alg,
		ContentType: "application/vp",
		Kid:         kid,
		Typ:         "application/" + TypeVPCOSE,
	}
}

// ParseCOSEPresentation parses a COSE_Sign1 presentation. The input is raw
// CBOR bytes (CBOR tag 18). Input it cannot parse returns a nil
// *COSEPresentation; when a check an option asks for fails, the parsed presentation
// comes back with the error, as from every other parser in this package.
func ParseCOSEPresentation(data []byte, opts ...PresentationOpt) (*COSEPresentation, error) {
	if _, err := checkOptions(opts, optrules.Verify, optrules.COSE); err != nil {
		return nil, err
	}
	if !cose.IsCOSESign1(data) {
		return nil, fmt.Errorf("input is not a COSE_Sign1 message")
	}

	prot, payload, _, err := cose.Parse1(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse COSE_Sign1: %w", err)
	}

	if !isCOSEPresentationTyp(prot.Typ) {
		return nil, fmt.Errorf("invalid COSE typ for presentation: got %.64q, want %q",
			prot.Typ, "application/"+TypeVPCOSE)
	}

	// The rules jose/jws.Verify reads a JWT payload by: no duplicate member,
	// valid UTF-8, bounded depth.
	payloadMap, err := jwtutil.DecodeJSONObject(payload)
	if err != nil {
		return nil, fmt.Errorf("COSE payload is not valid JSON: %w", err)
	}

	if err := joseenv.RefuseVCVPClaims(payloadMap); err != nil {
		return nil, err
	}

	if err := requireV2Presentation(PresentationData(payloadMap), TypeVPCOSE); err != nil {
		return nil, err
	}
	if err := refuseEmptyCredentialList(PresentationData(payloadMap)); err != nil {
		return nil, err
	}
	if err := requireEnvelopedCredentials(PresentationData(payloadMap), TypeVPCOSE); err != nil {
		return nil, err
	}

	p := &COSEPresentation{
		raw:         append([]byte(nil), data...),
		protected:   prot,
		payloadData: PresentationData(payloadMap),
		payloadJSON: payload,
		signed:      true,
	}

	return p, p.executeOptions(opts...)
}

func isCOSEPresentationTyp(typ string) bool {
	return vcdm.TypIs(typ, TypeVPCOSE)
}

// Deprecated: prefer AddProofByProvider.
func (p *COSEPresentation) AddProof(priv string, opts ...PresentationOpt) error {
	defaultSigner, err := signer.NewDefaultProvider(priv)
	if err != nil {
		return fmt.Errorf("failed to create default signer: %w", err)
	}
	return p.AddProofByProvider(defaultSigner, opts...)
}

func (p *COSEPresentation) AddProofByProvider(signerProvider signer.SignerProvider, opts ...PresentationOpt) error {
	if signerProvider == nil {
		return fmt.Errorf("signer provider cannot be nil")
	}

	options, err := checkOptions(opts, optrules.Sign, optrules.COSE)
	if err != nil {
		return err
	}
	if p.signingKey.PublicKey == nil {
		return fmt.Errorf(
			"no verification method is bound: the presentation was parsed, not built — use NewCOSEPresentation to sign it")
	}
	if err := refuseOverwrite(string(p.raw), options); err != nil {
		return err
	}

	coseAlg, err := cose.COSEAlgForJOSE(p.signingKey.Alg)
	if err != nil {
		return err
	}

	prot := presentationProtected(coseAlg, p.signingKey.ID)

	// WithChallenge and WithDomain passed here go into the signed payload as
	// nonce and aud, as on vp+jwt. The presentation takes the new payload only
	// once signing succeeds, so a failed call leaves no nonce behind.
	payloadData, payloadJSON := p.payloadData, p.payloadJSON
	if set := challengeDomainClaims(options); len(set) > 0 {
		payloadData = make(PresentationData, len(p.payloadData)+len(set))
		maps.Copy(payloadData, p.payloadData)
		maps.Copy(payloadData, set)
		if payloadJSON, err = json.Marshal(payloadData); err != nil {
			return fmt.Errorf("failed to marshal payload: %w", err)
		}
	}

	signFn := func(digest []byte) ([]byte, error) {
		raw, err := signerProvider.Sign(digest)
		if err != nil {
			return nil, err
		}
		sig := jwtutil.TrimRecoveryByte(raw)
		return signer.LowSSignature(p.signingKey.PublicKey.Curve, sig), nil
	}

	coseBytes, err := cose.Sign1(prot, payloadJSON, signFn)
	if err != nil {
		return fmt.Errorf("COSE_Sign1 signing failed: %w", err)
	}

	// Verify the signature against the signing key's public key to catch
	// signer/key mismatches early, as jwt.SigningKey.Accept does for JOSE.
	if _, _, verr := cose.Verify1(coseBytes, p.signingKey.PublicKey, []int{coseAlg}); verr != nil {
		return fmt.Errorf("the signature does not verify against verification method %q: %w",
			errtext.Clip(p.signingKey.ID), verr)
	}

	// Commit only once there is a signature to commit, and undo it if the
	// caller's checks reject what was signed, so a failed call leaves the
	// presentation as it found it, as on vp+jwt.
	prev := *p
	p.raw, p.protected, p.signed = coseBytes, prot, true
	p.payloadData, p.payloadJSON = payloadData, payloadJSON
	if err := p.executeOptions(signingOptions(opts)...); err != nil {
		*p = prev
		return err
	}

	return nil
}

// AddCustomProof is not supported for COSE presentations: there is no signing
// input to hand out (see GetSigningInput). Sign with AddProofByProvider, whose
// SignerProvider can delegate to an HSM.
func (p *COSEPresentation) AddCustomProof(proof *dto.Proof, opts ...PresentationOpt) error {
	if _, err := checkOptions(opts, optrules.Attach, optrules.COSE); err != nil {
		return err
	}
	return fmt.Errorf("%w: AddCustomProof is not supported for COSE presentations; use AddProofByProvider", errors.ErrUnsupported)
}

// GetSigningInput returns an error. A COSE_Sign1 signature covers the encoded
// Sig_structure (RFC 9052 §4.4), not the payload, and nothing outside the SDK
// can attach one (AddCustomProof is not supported). Sign with
// AddProofByProvider, whose SignerProvider can delegate to an HSM.
func (p *COSEPresentation) GetSigningInput() ([]byte, error) {
	return nil, fmt.Errorf("%w: a COSE presentation has no signing input to sign outside the SDK; sign it with AddProofByProvider", errors.ErrUnsupported)
}

func (p *COSEPresentation) Verify(opts ...PresentationOpt) error {
	// As on COSECredential: a nil presentation is an error, not a panic.
	if p == nil {
		return fmt.Errorf("presentation is nil")
	}
	if _, err := checkOptions(opts, optrules.Verify, optrules.COSE); err != nil {
		return err
	}
	opts = append(verifyOptions(opts), WithVerifyProof())
	return p.executeOptions(opts...)
}

// Serialize returns a copy of the full COSE_Sign1 bytes, so changing it does
// not change what Hash and Verify read.
func (p *COSEPresentation) Serialize() (any, error) {
	if !p.signed {
		return nil, fmt.Errorf("presentation must be signed before serializing")
	}
	return bytes.Clone(p.raw), nil
}

func (p *COSEPresentation) Hash() (string, error) {
	if !p.signed {
		return "", fmt.Errorf("presentation must be signed before hashing")
	}
	h := sha256.Sum256(p.raw)
	return hex.EncodeToString(h[:]), nil
}

func (p *COSEPresentation) GetContents() ([]byte, error) {
	return json.Marshal(p.payloadData)
}

func (p *COSEPresentation) GetType() string {
	return TypeCOSE
}

func (p *COSEPresentation) ExtractField(path string) any {
	return extractFieldFromMap(map[string]interface{}(p.payloadData), path)
}

func (p *COSEPresentation) executeOptions(opts ...PresentationOpt) error {
	options := getOptions(opts...)

	if err := checkCredentialCount(p.payloadData, options); err != nil {
		return fmt.Errorf("presentation verification failed: %w", err)
	}

	// The holder's proof first, then the enclosed credentials, as on vp+jwt:
	// each credential costs a DID resolution and a proof check, so a
	// presentation the holder's own proof refuses costs none.
	if options.isVerifyProof {
		if err := p.verifyCOSEProof(options); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
		// exp and nbf bound the signature, not the presentation, so they
		// belong to this check and not to the optional expiry check on
		// validFrom/validUntil.
		if err := jwtutil.CheckTimeClaims(map[string]interface{}(p.payloadData), options.leeway); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
		if err := checkChallengeAndDomain(p.payloadData, options); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
	}

	if options.isValidateVC {
		if err := verifyCredentials(p.payloadData, options); err != nil {
			return fmt.Errorf("presentation verification failed: verify credentials: %w", err)
		}
	}

	if options.isCheckExpiration {
		if err := checkExpiration(p.payloadData, options.leeway); err != nil {
			return fmt.Errorf("failed to check expiration: %w", err)
		}
	}

	return nil
}

func (p *COSEPresentation) verifyCOSEProof(options *presentationOptions) error {
	if !p.signed || len(p.raw) == 0 {
		return fmt.Errorf("presentation is not signed")
	}

	prot := p.protected
	if prot.Kid == "" {
		return fmt.Errorf("COSE protected header has no kid")
	}
	// Refuse an algorithm the SDK does not verify with before resolving any
	// DID, as the JWT route does.
	if _, err := cose.JOSEAlgForCOSE(prot.Alg); err != nil {
		return err
	}

	body, err := jwtutil.DecodeJSONObject(p.payloadJSON)
	if err != nil {
		return fmt.Errorf("invalid payload JSON: %w", err)
	}

	// The route declares the kind; a payload whose type names the other kind,
	// or both, is refused as on the JWT route.
	purpose, err := signerkey.Settle(signerkey.Authentication, fmt.Sprintf("COSE typ %q", prot.Typ), "COSE", body)
	if err != nil {
		return err
	}
	signed := signerkey.Signed{Format: "COSE", Claims: body, Purpose: purpose, Kid: prot.Kid}
	return signerkey.Verify(context.Background(), options.resolver, signed, func(publicKey *ecdsa.PublicKey, alg string) error {
		coseAlg, err := cose.COSEAlgForJOSE(alg)
		if err != nil {
			return err
		}
		_, _, err = cose.Verify1(p.raw, publicKey, []int{coseAlg})
		return err
	})
}
