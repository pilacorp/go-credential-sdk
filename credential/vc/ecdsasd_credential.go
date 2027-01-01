package vc

import (
	"errors"
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/common/dto"
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/credential/internal/optrules"
	"github.com/pilacorp/go-credential-sdk/credential/internal/vcdm"
)

// ECDSASDCredential is a JSON-LD credential signed with the ecdsa-sd-2023
// cryptosuite. Issuers sign a base proof; holders Derive a reduced credential.
type ECDSASDCredential struct {
	base *JSONCredential
}

// json is the wrapped credential, nil when e is nil or a zero value: the
// methods of a nil *JSONCredential return an error.
func (e *ECDSASDCredential) json() *JSONCredential {
	if e == nil {
		return nil
	}
	return e.base
}

var _ Credential = (*ECDSASDCredential)(nil)

// NewECDSASDCredential builds an unsigned ecdsa-sd-2023 credential.
func NewECDSASDCredential(vcc CredentialContents, opts ...CredentialOpt) (*ECDSASDCredential, error) {
	jc, err := NewJSONCredential(vcc, opts...)
	if err != nil {
		return nil, err
	}
	return &ECDSASDCredential{base: jc}, nil
}

// ParseECDSASDCredential parses a JSON-LD credential for ecdsa-sd-2023 use:
// issuers parse a raw document then sign with AddProof/AddProofByProvider;
// holders parse an issued base credential then Derive.
func ParseECDSASDCredential(rawJSON []byte, opts ...CredentialOpt) (*ECDSASDCredential, error) {
	jc, err := ParseJSONCredential(rawJSON, opts...)
	if err != nil {
		return nil, err
	}
	return &ECDSASDCredential{base: jc}, nil
}

// AddProofByProvider signs the credential into an ecdsa-sd-2023 base proof.
// mandatoryPaths are always disclosed; all other claims become selectively
// disclosable. Each path is either a JSON Pointer ("/credentialSubject/name",
// as in the W3C spec) or a dot path ("credentialSubject.name"). An empty path is
// refused, wrapping jose.ErrInvalidArgument; to make the whole credential
// mandatory, list each of its top-level members.
//
// A holder can leave out of a derived credential whatever is not mandatory,
// and the verifier cannot tell: without credentialStatus it checks no status,
// without validUntil the credential does not expire. Include "/issuer", for only a
// mandatory member of the credential itself ties what is shown to it, and each of these
// the credential has: "/validFrom" and "/validUntil" ("/issuanceDate" and
// "/expirationDate" under VC 1.1), "/credentialStatus", "/credentialSchema",
// "/termsOfUse", "/relatedResource" and "/renderMethod", and any other object that
// states a value for one of these again by its id. A path to a member the credential
// does not have is an error.
//
// A credential with a member that is an ordered list (@list) is refused. Sign
// it with ecdsa-rdfc-2019, or keep the order with @json, the type VC Data Model
// 2.0 §6.1 recommends where order matters: in the @context, give the term
// "@type": "@json" and no @container, and write the value as an object that
// holds the array, such as {"items": ["a", "b"]}. An array written there
// without the object is, in some shapes, refused or signed but impossible to
// reveal.
//
// A credential that embeds another one which leads back to it is refused with
// ErrNotCompactedForm, whose godoc says how to issue it: a holder can leave
// parts of it out.
//
// The proof is bound to the VM WithVerificationMethodKey pins, or by default
// the assertionMethod VM verificationmethod.SelectDefaultSigningVM picks; it must
// hold a P-256 key. Verification still accepts the
// secp256k1 base proofs earlier versions could issue.
func (e *ECDSASDCredential) AddProofByProvider(signerProvider signer.SignerProvider, mandatoryPaths []string, opts ...CredentialOpt) error {
	if e.json() == nil {
		return errNilCredential
	}
	if signerProvider == nil {
		return fmt.Errorf("signer provider cannot be nil")
	}
	mandatoryPointers, err := dotPathsToPointers(mandatoryPaths)
	if err != nil {
		return fmt.Errorf("mandatory paths: %w", err)
	}
	options, err := checkOptions(e.base.with(opts), optrules.Sign, optrules.JSONLD)
	if err != nil {
		return err
	}
	jsonld := options.pinToSign()
	if err := requireConformingToSign(e.base.credentialData, jsonld); err != nil {
		return fmt.Errorf("cannot sign: %w", err)
	}
	if err := e.base.executeOptions(signingOptions(opts)...); err != nil {
		return err
	}
	// The derived credential would be refused for it at Verify.
	if err := checkFormToSign(e.base.credentialData, dto.Proof{Type: jsonmap.DataIntegrityProof, Cryptosuite: jsonmap.ECDSASD2023}, jsonld); err != nil {
		return fmt.Errorf("cannot sign: %w", err)
	}
	vm, vmURL, err := e.base.resolveSigningVMEntry(opts...)
	if err != nil {
		return err
	}

	kind, ok := verificationmethod.VMKeyKind(vm)
	if !ok {
		return fmt.Errorf("verification method %q has an unrecognized key type", errtext.Clip(vmURL))
	}

	switch kind {
	case verificationmethod.KeyP256:
		vmPub, err := verificationmethod.ECPubFromVM(vm)
		if err != nil {
			return fmt.Errorf("verification method %q: %w", errtext.Clip(vmURL), err)
		}

		return (*jsonmap.JSONMap)(&e.base.credentialData).AddECDSASDBaseProof(
			signerProvider, vmURL, "assertionMethod", mandatoryPointers,
			jsonmap.WithVMPublicKey(vmPub), jsonmap.WithContextLoader(jsonld.ContextLoader))
	default:
		return fmt.Errorf("unsupported key kind %v for ecdsa-sd-2023 credential", kind)
	}
}

// Derive returns a new credential revealing the mandatory claims plus
// selectivePaths (JSON Pointers or dot paths, as for AddProofByProvider); the
// rest are removed. An empty path is refused, wrapping jose.ErrInvalidArgument;
// to reveal the whole credential, list each of its top-level members except
// proof.
//
// Leaving out a member the data model requires (issuanceDate under VC 1.1,
// credentialSubject) is refused with ErrNonConformingDocument: Verify would
// refuse the result. So is a base whose type lacks VerifiableCredential, with
// any paths. The receiver is unchanged. The result is a plain *JSONCredential:
// a derived SD credential cannot be derived again.
func (e *ECDSASDCredential) Derive(selectivePaths []string) (*JSONCredential, error) {
	if e.json() == nil {
		return nil, errNilCredential
	}
	selectivePointers, err := dotPathsToPointers(selectivePaths)
	if err != nil {
		return nil, fmt.Errorf("selective paths: %w", err)
	}
	derived, err := (*jsonmap.JSONMap)(&e.base.credentialData).DeriveECDSASD(selectivePointers, e.base.jsonld())
	if err != nil {
		return nil, fmt.Errorf("failed to derive selective disclosure: %w", err)
	}
	if err := checkDerived(e.base.credentialData, CredentialData(derived)); err != nil {
		return nil, err
	}
	return &JSONCredential{keptLoader: e.base.keptLoader, credentialData: CredentialData(derived)}, nil
}

// checkDerived refuses a derived credential that misses a member the data model
// requires. A base credential that did not conform itself, as earlier versions
// could issue, still derives, since WithLegacyDocuments reads the result; one
// whose type lacks VerifiableCredential does not, since Verify refuses it with
// or without that option.
func checkDerived(base, derived CredentialData) error {
	if err := vcdm.RequireCredentialType(derived["type"]); err != nil {
		return fmt.Errorf("cannot derive, Verify would refuse the result, under WithLegacyDocuments too: %w", err)
	}
	byName := func(m CredentialData) error {
		doc, err := wireForm(m)
		if err != nil {
			return err
		}
		return vcdm.CheckCredential(doc, vcdm.Options{})
	}
	err := byName(derived)
	if !errors.Is(err, ErrNonConformingDocument) || errors.Is(byName(base), ErrNonConformingDocument) {
		return nil
	}
	return fmt.Errorf("the paths revealed leave a credential Verify would refuse, reveal the member it misses as well: %w", err)
}

// --- consumer surface: forwarded to the wrapped JSONCredential ---

func (e *ECDSASDCredential) Verify(opts ...CredentialOpt) error { return e.json().Verify(opts...) }

func (e *ECDSASDCredential) Serialize() (any, error) { return e.json().Serialize() }

func (e *ECDSASDCredential) GetContents() ([]byte, error) { return e.json().GetContents() }

func (e *ECDSASDCredential) GetType() string { return e.base.GetType() }

func (e *ECDSASDCredential) Hash() (string, error) { return e.json().Hash() }

func (e *ECDSASDCredential) ExtractField(path string) any { return e.base.ExtractField(path) }
