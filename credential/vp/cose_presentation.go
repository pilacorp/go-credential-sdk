package vp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jwt"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/coseenv"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/signerkey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
	"github.com/pilacorp/go-credential-sdk/credential/vc"
	"github.com/pilacorp/go-credential-sdk/jose"
	josejwt "github.com/pilacorp/go-credential-sdk/jose/jwt"
)

// COSEPresentation implements W3C VC 2.0 Securing Verifiable Presentations
// using COSE (vc-jose-cose §3.3.2). The unsecured Verifiable Presentation is
// the unencoded COSE_Sign1 payload (JSON bytes), and the protected header
// carries typ: "application/vp+cose" and the CWT Claims header (label 15,
// RFC 9597). iss, exp, nbf and iat are read from that header only; members
// of those names in the payload are presentation data.
type COSEPresentation struct {
	keptLoader
	// env is the signed message, or the payload to sign until it is signed,
	// with the one decode of that payload every check reads. ExtractField
	// hands out copies of its values only.
	env        coseenv.Message
	signingKey jwt.SigningKey // Verification method; zero for a parsed presentation
}

// presentationCOSE is the vp+cose profile (vc-jose-cose §3.3.2): a holder
// signs it under authentication.
var presentationCOSE = coseenv.Profile{
	Kind:        "presentation",
	MediaType:   TypeVPCOSE,
	ContentType: "application/vp",
	Purpose:     signerkey.Authentication,
}

var _ Presentation = (*COSEPresentation)(nil)

// Media types for COSE-secured presentations per vc-jose-cose.
const (
	TypeVPCOSE = vcdm.MediaTypeVPCOSE
	// TypeCOSE is what GetType reports for a presentation secured with COSE.
	TypeCOSE = "COSE"
)

// NewCOSEPresentation creates a new Verifiable Presentation secured with COSE
// per W3C vc-jose-cose §3.3.2. AddProofByProvider writes the signing time as
// iat (VC-JOSE-COSE §3.3.3) in the protected CWT Claims header and no other
// claim there. Challenge and domain go into the payload
// as nonce and aud, as on vp+jose. nonce stays there because every nonce claim
// in the CWT registry is a byte string (key 10, RFC 9711 §4.1, 8 to 64 bytes)
// and WithChallenge is a text string; aud stays beside it so a verifier reads
// challenge and domain from one place on both envelopes.
//
// The presentation is expanded as JSON-LD, so a context the SDK does not bundle
// needs WithContextLoader.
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

	kept := keptLoader{options.contextLoader}
	jsonld := options.pinToSign()
	if err := requireConformingCOSE(payloadData, true, jsonld); err != nil {
		return nil, err
	}

	maps.Copy(payloadData, challengeDomainClaims(options))

	payloadJSON, err := json.Marshal(payloadData)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal payload: %w", err)
	}

	// The parser's rules run on the bytes that will be signed before the DID
	// is resolved, as joseenv.Seal does for vp+jwt: a payload the parser
	// refuses, a vc or vp claim among the caller's fields included, is
	// refused here rather than signed.
	placeholder, err := presentationCOSE.Placeholder(options.verificationMethodKey, payloadJSON)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseCOSEPresentation(placeholder)
	if err != nil {
		return nil, fmt.Errorf("the SDK cannot parse back this presentation: %w", err)
	}

	if err := requireHolderOrKeyURL(vpc.Holder, options.verificationMethodKey); err != nil {
		return nil, err
	}
	signingKey, err := jwt.ResolveJOSESigningKey(context.Background(), vpc.Holder,
		presentationCOSE.Purpose.String(), options.verificationMethodKey, options.resolver)
	if err != nil {
		return nil, err
	}

	// The presentation keeps the encoded payload and a decode of it, not the
	// maps the caller passed.
	p := &COSEPresentation{
		keptLoader: kept,
		env:        parsed.env.Unsigned(),
		signingKey: signingKey,
	}
	return p, p.executeOptions(handDown(opts, jsonld)...)
}

// ParseCOSEPresentation parses a COSE_Sign1 presentation. The input is raw
// CBOR bytes (CBOR tag 18). Input it cannot parse returns a nil
// *COSEPresentation; when a check an option asks for fails, the parsed presentation
// comes back with the error, as from every other parser in this package.
func ParseCOSEPresentation(data []byte, opts ...PresentationOpt) (*COSEPresentation, error) {
	options, err := checkOptions(opts, optrules.Verify, optrules.COSE)
	if err != nil {
		return nil, err
	}
	env, err := presentationCOSE.Open(data)
	if err != nil {
		return nil, err
	}
	payloadMap := env.Document()

	if err := requireV2Presentation(PresentationData(payloadMap), TypeVPCOSE); err != nil {
		return nil, err
	}
	if err := checkCredentialMember(PresentationData(payloadMap)); err != nil {
		return nil, err
	}
	if err := requireEnvelopedCredentials(PresentationData(payloadMap), TypeVPCOSE); err != nil {
		return nil, err
	}

	p := &COSEPresentation{keptLoader: keptLoader{options.contextLoader}, env: env}

	return p, p.executeOptions(opts...)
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
	if p == nil {
		return errNilPresentation
	}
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
	if err := refuseOverwrite(string(p.env.Bytes()), options); err != nil {
		return err
	}

	// The signing time goes in the protected CWT Claims header as iat;
	// challenge and domain go into the payload as
	// nonce and aud, as on vp+jose. Every nonce claim in the CWT registry is a
	// byte string (key 10, RFC 9711 §4.1, 8 to 64 bytes) and WithChallenge is a
	// text string; aud stays beside nonce so a verifier reads challenge and
	// domain from one place on both envelopes. The presentation
	// takes the new payload only once signing succeeds, so a failed call
	// leaves no nonce behind.
	payload := p.env.Payload()
	if set := challengeDomainClaims(options); len(set) > 0 {
		// Numbers stay as written (json.Number), so adding the two claims
		// changes no other value of the payload.
		doc, err := jose.DecodeJSONObject(payload)
		if err != nil {
			return fmt.Errorf("failed to decode payload: %w", err)
		}
		maps.Copy(doc, set)
		if payload, err = json.Marshal(doc); err != nil {
			return fmt.Errorf("failed to marshal payload: %w", err)
		}
	}

	// The challenge and domain change nothing these checks read, so they run on
	// the presentation as it is, before the signer does, as on vp+jwt.
	if err := p.executeOptions(signingOptions(p.with(opts))...); err != nil {
		return err
	}

	env, err := presentationCOSE.Seal(payload, p.signingKey, signerProvider)
	if err != nil {
		return err
	}
	p.env = env
	return nil
}

// AddCustomProof is not supported for COSE presentations: there is no signing
// input to hand out (see GetSigningInput). Sign with AddProofByProvider, whose
// SignerProvider can delegate to an HSM.
func (p *COSEPresentation) AddCustomProof(proof *dto.Proof, opts ...PresentationOpt) error {
	if p == nil {
		return errNilPresentation
	}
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
	if p == nil {
		return nil, errNilPresentation
	}
	return nil, fmt.Errorf("%w: a COSE presentation has no signing input to sign outside the SDK; sign it with AddProofByProvider", errors.ErrUnsupported)
}

func (p *COSEPresentation) Verify(opts ...PresentationOpt) error {
	// As on COSECredential: a nil presentation is an error, not a panic.
	if p == nil {
		return errNilPresentation
	}
	if err := checkVerifyOptions(opts, optrules.COSE); err != nil {
		return err
	}
	if !p.env.Signed() {
		return fmt.Errorf("presentation must be signed before verifying")
	}
	opts = append(verifyOptions(p.with(opts)), WithVerifyProof())
	return p.executeOptions(opts...)
}

// Serialize returns a copy of the full COSE_Sign1 bytes, so changing it does
// not change what Hash and Verify read.
func (p *COSEPresentation) Serialize() (any, error) {
	if p == nil {
		return nil, errNilPresentation
	}
	if !p.env.Signed() {
		return nil, fmt.Errorf("presentation must be signed before serializing")
	}
	return bytes.Clone(p.env.Bytes()), nil
}

func (p *COSEPresentation) Hash() (string, error) {
	if p == nil {
		return "", errNilPresentation
	}
	if !p.env.Signed() {
		return "", fmt.Errorf("presentation must be signed before hashing")
	}
	h := sha256.Sum256(p.env.Bytes())
	return hex.EncodeToString(h[:]), nil
}

// GetContents returns a copy of the payload as signed, or as it will be
// signed before AddProofByProvider.
func (p *COSEPresentation) GetContents() ([]byte, error) {
	if p == nil {
		return nil, errNilPresentation
	}
	return bytes.Clone(p.env.Payload()), nil
}

func (p *COSEPresentation) GetType() string {
	return TypeCOSE
}

// ExtractField returns a copy of the payload value at path: changing it
// changes neither GetContents nor what Verify decides. An iss in the payload
// does not name the signer and is compared with nothing; the one that counts is
// in the CWT Claims header.
func (p *COSEPresentation) ExtractField(path string) any {
	return p.env.Field(path)
}

func (p *COSEPresentation) executeOptions(opts ...PresentationOpt) error {
	options := getOptions(opts...)
	jsonld := options.pinJSONLD()
	doc := PresentationData(p.env.Document())

	if err := checkCredentialCount(doc, options); err != nil {
		return fmt.Errorf("presentation verification failed: %w", err)
	}

	if options.isVerifyProof {
		if err := requireVerifier(options); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
		if err := p.env.Verify(options.resolver, options.keyRule.AcceptKey()); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
		if err := checkTokenHolder(doc, p.env.Registered(), options); err != nil {
			return fmt.Errorf("presentation verification failed: %w", err)
		}
		// exp and nbf of the CWT Claims header bound the signature, not
		// the presentation, so they belong to this check and not to the
		// optional expiry check on validFrom/validUntil.
		if err := p.env.CheckSignatureTime(options.leeway); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
		if err := checkChallenge(doc, options); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
		if err := checkCOSEAudience(p.env.Registered(), doc, options); err != nil {
			return fmt.Errorf("presentation verification failed: verify proof: %w", err)
		}
		// VC-JOSE-COSE §5.4, after the signature, as on vp+jwt.
		if options.verifiesConformance() {
			if err := requireConformingCOSE(doc, false, jsonld); err != nil {
				return fmt.Errorf("presentation verification failed: %w", err)
			}
		}
	}

	return checkAfterProof(doc, options, "presentation verification failed: verify credentials", nil)
}

// checkCOSEAudience checks the two places a vp+cose presentation can carry its
// audience: the aud of the CWT Claims header (VC-JOSE-COSE §3.3.3, RFC 8392
// §3.1.3) and the payload's aud, where WithDomain writes it. Each one present
// is held to checkAudience, and a verifier that names itself needs one of
// them, so a holder whose COSE library writes aud only in the header is
// accepted. Taking either place is the SDK's own rule, not a standard's. The
// header aud is typed when the message is parsed; the payload aud is typed
// here before either rule runs, so a malformed one is refused as malformed
// whatever the options, as checkAudience promises.
func checkCOSEAudience(header, payload map[string]interface{}, options *presentationOptions) error {
	if err := josejwt.CheckAud(payload, ""); errors.Is(err, jose.ErrMalformed) {
		return err
	}
	_, inHeader := header["aud"]
	_, inPayload := payload["aud"]
	if inHeader {
		if err := checkAudience(header, options); err != nil {
			return fmt.Errorf("CWT Claims header: %w", err)
		}
	}
	if inPayload || !inHeader {
		return checkAudience(payload, options)
	}
	return nil
}
