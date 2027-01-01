package ecdsasd

import (
	"crypto/ecdsa"
	"errors"
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/common/signer"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/eckey"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
)

// Cryptosuite is the W3C Data Integrity cryptosuite identifier implemented here.
const Cryptosuite = "ecdsa-sd-2023"

// CreateBaseProof produces an ecdsa-sd-2023 base proof value over document.
// proofConfig holds the proof options (type/cryptosuite/created/
// verificationMethod/proofPurpose) without proofValue. A created or expires that
// is not a date-time string with a time zone and a year from 0000 to 9999 is an
// error. mandatoryPointers are JSON Pointers (RFC 6901)
// the issuer forces to always be disclosed; every other statement becomes
// selectively disclosable. issuerSigner signs the base signature with the
// issuer's P-256 key. The document body is left unchanged.
// Every mandatory pointer must be "", the whole document (RFC 6901 §5), or start
// with "/", and must match document.
//
// issuerPub is the key the verification method publishes. The base signature is
// checked against it and folded to low S. Without it, or when it is nil, the
// signature goes into the proof as issuerSigner returned it, and a wrong one is
// not noticed here; VerifyBaseProof finds it. Either way a recovery byte after
// the 64 bytes of r||s is dropped. Values after the first are ignored.
//
// A document with a member that is an ordered list (@list) is refused, here and
// by DeriveProof and VerifyBaseProof; the godoc of
// vc.ECDSASDCredential.AddProofByProvider says what to use instead.
//
// A document under a context this SDK does not bundle needs
// CreateBaseProofWithOptions.
func CreateBaseProof(document map[string]interface{}, proofConfig map[string]interface{}, mandatoryPointers []string, issuerSigner signer.SignerProvider, issuerPub ...*ecdsa.PublicKey) (string, error) {
	var pub *ecdsa.PublicKey
	if len(issuerPub) > 0 {
		pub = issuerPub[0]
	}
	return CreateBaseProofWithOptions(document, proofConfig, mandatoryPointers, issuerSigner, pub)
}

// CreateBaseProofWithOptions is CreateBaseProof with opts, which carries the
// loader of the contexts this SDK does not bundle and the limits on the JSON-LD
// work. issuerPub may be nil, as there.
func CreateBaseProofWithOptions(document map[string]interface{}, proofConfig map[string]interface{}, mandatoryPointers []string, issuerSigner signer.SignerProvider, issuerPub *ecdsa.PublicKey, opts ...processor.JSONLDOptions) (string, error) {
	jsonld, err := ldproc.PinOptions(opts...)
	if err != nil {
		return "", err
	}
	proofType, _ := proofConfig["type"].(string)
	if err := diproof.CheckDatesToSign(proofType, proofConfig); err != nil {
		return "", fmt.Errorf("ecdsasd: %w", err)
	}
	if err := checkPointers(document, mandatoryPointers); err != nil {
		return "", err
	}
	if issuerPub != nil && !eckey.IsPoint(issuerPub) {
		return "", errIssuerKeyNotPoint
	}
	return createBaseProof(document, proofConfig, mandatoryPointers, issuerSigner, issuerPub, jsonld)
}

// errIssuerKeyNotPoint refuses an issuer key that is not a point on its
// curve, so a broken key is not reported as a bad signature.
var errIssuerKeyNotPoint = fmt.Errorf("ecdsasd: issuer key: %w", eckey.ErrNotPoint)

// errIssuerKeyNil refuses a verification without an issuer key.
var errIssuerKeyNil = errors.New("ecdsasd: issuer public key is nil")

// DeriveProof produces a revealed document plus a derived (disclosure) proof
// value, revealing the mandatory statements plus those addressed by
// selectivePointers (JSON Pointers). The base credential is not modified. Every
// selective pointer must be "", which reveals the whole document (RFC 6901 §5),
// or start with "/", and must match document; the mandatory pointers stored in
// the base proof are read as they were issued. opts carries the loader of the
// contexts this SDK does not bundle.
func DeriveProof(document map[string]interface{}, baseProofValue string, selectivePointers []string, opts ...processor.JSONLDOptions) (map[string]interface{}, string, error) {
	jsonld, err := ldproc.PinOptions(opts...)
	if err != nil {
		return nil, "", err
	}
	if err := checkPointers(document, selectivePointers); err != nil {
		return nil, "", err
	}
	dd, err := createDisclosureData(document, baseProofValue, selectivePointers, jsonld)
	if err != nil {
		return nil, "", err
	}
	proofValue, err := serializeDisclosureProofValue(&specDerivedProof{
		BaseSignature:    dd.baseSignature,
		PublicKey:        dd.publicKey,
		Signatures:       dd.signatures,
		LabelMap:         dd.labelMap,
		MandatoryIndexes: dd.mandatoryIndexes,
	})
	if err != nil {
		return nil, "", err
	}
	return dd.revealDoc, proofValue, nil
}

// VerifyBaseProof verifies an ecdsa-sd-2023 base proof. It is the check an
// issuer runs on a proof it still holds. Verifiers use VerifyProof, which
// refuses this header because the base proof carries the HMAC key. It checks no
// date: neither the form of created and expires nor whether the proof has
// expired. opts carries the loader of the contexts this SDK does not bundle.
func VerifyBaseProof(document map[string]interface{}, proofConfig map[string]interface{}, proofValue string, issuerPub *ecdsa.PublicKey, opts ...processor.JSONLDOptions) error {
	jsonld, err := ldproc.PinOptions(opts...)
	if err != nil {
		return err
	}
	return verifyBaseProof(document, proofConfig, proofValue, issuerPub, jsonld)
}

// VerifyProof verifies an ecdsa-sd-2023 derived proof against the issuer's
// public key. DI ECDSA 1.0 §3.5.8 accepts only the derived header 0xd95d01.
// A base proof (0xd95d00) carries the HMAC key and is refused here; the issuer
// checks that proof when it is created, by giving CreateBaseProof its public
// key, or with VerifyBaseProof. It checks no date: neither the form of created
// and expires nor whether the proof has expired. Verify of vc and vp check both.
// opts carries the loader of the contexts this SDK does not bundle, and the
// limits on the work.
func VerifyProof(document map[string]interface{}, proofConfig map[string]interface{}, proofValue string, issuerPub *ecdsa.PublicKey, opts ...processor.JSONLDOptions) error {
	jsonld, err := ldproc.PinOptions(opts...)
	if err != nil {
		return err
	}
	return verifyProof(canonicalizer(document, jsonld), proofConfig, proofValue, issuerPub, jsonld)
}
