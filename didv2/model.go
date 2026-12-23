package didv2

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/didcontract"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/didv2/issuer"
)

// DIDTxResult represents the complete result of a DID generation operation.
//
// It contains all the necessary information for DID issuance:
//   - The DID identifier (e.g., "did:nda:0x...")
//   - The DID Document (W3C compliant)
//   - The raw transaction ready for blockchain submission
//   - The secret (private key) if a new key pair was generated
type DIDTxResult struct {
	// DID is the full DID identifier string (e.g., "did:nda:0x1234...").
	DID string `json:"did"`
	// Secret contains the private key if a new key pair was generated.
	// This is only populated when using GenerateDID().
	Secret *Secret `json:"secret"`
	// Document is the W3C-compliant DID Document containing verification methods
	// and metadata.
	Document *did.DIDDocument `json:"document"`
	// Transaction is the signed raw transaction ready for blockchain submission.
	// The SDK does not submit this transaction; it must be submitted separately.
	Transaction *didcontract.Transaction `json:"transaction"`
}

// Secret represents the private key of a DID.
//
// This is only included in DIDTxResult when a new key pair is automatically
// generated (e.g., via GenerateDID()). Store this securely as it proves
// ownership of the DID.
type Secret struct {
	// PrivateKeyHex is the private key in hexadecimal format (with "0x" prefix).
	PrivateKeyHex string `json:"privateKeyHex"`
}

// UpdateCapability is a CAP_UPDATE an authority signed for one DID. Pass it to
// GenerateSetAttributeTransaction: the transaction has to carry the same
// issuer, CapID and signature, which is why they travel together.
//
// The signature also covers the DID registry address and the issuer's epoch,
// not the chain id: a capability is good only at that registry address (on
// every chain where the registry has that address), and only while the
// issuer's epoch there stays the same. Registry and Epoch record what it was
// signed over. GenerateSetAttributeTransaction refuses a capability whose
// Registry is not the registry the transaction goes to. It cannot check Epoch
// without reading the chain: a capability signed at an epoch the issuer has
// since left recovers to another signer, and the contract reverts the
// transaction.
type UpdateCapability struct {
	// IssuerAddress is the authority that signed it.
	IssuerAddress string `json:"issuer_address"`
	// DIDAddress is the DID allowed to send updates under it.
	DIDAddress string `json:"did_address"`
	// CapID is the capability id the signature covers.
	CapID string `json:"cap_id"`
	// Registry is the DID registry contract the signature covers.
	Registry string `json:"registry"`
	// Epoch is the issuer's capability epoch the signature covers.
	Epoch uint64 `json:"epoch"`
	// Signature is the CAP_UPDATE signature.
	Signature *issuer.Signature `json:"-"`
}

// updateCapabilityJSON writes v, r and s as 0x hex. As JSON numbers r and s run
// to 78 digits, and JSON.parse in a JavaScript client rounds them into another
// signature.
type updateCapabilityJSON struct {
	IssuerAddress string `json:"issuer_address"`
	DIDAddress    string `json:"did_address"`
	CapID         string `json:"cap_id"`
	Registry      string `json:"registry"`
	Epoch         uint64 `json:"epoch"`
	V             string `json:"v"`
	R             string `json:"r"`
	S             string `json:"s"`
}

// MarshalJSON writes v, r and s as 0x hex strings in the shortest form.
func (c UpdateCapability) MarshalJSON() ([]byte, error) {
	if c.Signature == nil || c.Signature.V == nil || c.Signature.R == nil || c.Signature.S == nil {
		return nil, errors.New("update capability: signature v, r, s are required")
	}

	return json.Marshal(updateCapabilityJSON{
		IssuerAddress: c.IssuerAddress, DIDAddress: c.DIDAddress, CapID: c.CapID,
		Registry: c.Registry, Epoch: c.Epoch,
		V: hexutil.EncodeBig(c.Signature.V), R: hexutil.EncodeBig(c.Signature.R), S: hexutil.EncodeBig(c.Signature.S),
	})
}

// UnmarshalJSON reads v, r and s as 0x hex strings, accepting leading zeros.
func (c *UpdateCapability) UnmarshalJSON(b []byte) error {
	var w updateCapabilityJSON
	if err := json.Unmarshal(b, &w); err != nil {
		return fmt.Errorf("update capability: %s", errtext.Quote(err.Error()))
	}

	v, err := signatureWord("v", w.V)
	if err != nil {
		return err
	}

	r, err := signatureWord("r", w.R)
	if err != nil {
		return err
	}

	s, err := signatureWord("s", w.S)
	if err != nil {
		return err
	}

	*c = UpdateCapability{
		IssuerAddress: w.IssuerAddress, DIDAddress: w.DIDAddress, CapID: w.CapID,
		Registry: w.Registry, Epoch: w.Epoch,
		Signature: &issuer.Signature{V: v, R: r, S: s},
	}

	return nil
}

// signatureWord reads one signature value: 0x and 1 to 64 hex digits.
func signatureWord(name, text string) (*big.Int, error) {
	digits := text
	if len(digits) >= 2 && digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X') {
		digits = digits[2:]
	} else {
		digits = ""
	}

	if len(digits)%2 == 1 {
		digits = "0" + digits
	}

	raw, err := hex.DecodeString(digits)
	if err != nil || len(raw) == 0 || len(raw) > 32 {
		return nil, fmt.Errorf("update capability: %s must be 0x followed by 1 to 64 hex digits, got %s",
			name, errtext.Quote(text))
	}

	return new(big.Int).SetBytes(raw), nil
}
