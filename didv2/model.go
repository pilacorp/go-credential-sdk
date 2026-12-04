package didv2

import (
	"encoding/json"
	"errors"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/didcontract"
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
type UpdateCapability struct {
	// IssuerAddress is the authority that signed it.
	IssuerAddress string `json:"issuer_address"`
	// DIDAddress is the DID allowed to send updates under it.
	DIDAddress string `json:"did_address"`
	// CapID is the capability id the signature covers.
	CapID string `json:"cap_id"`
	// Signature is the CAP_UPDATE signature.
	Signature *issuer.Signature `json:"-"`
}

// updateCapabilityJSON writes v, r and s as 0x hex. As JSON numbers r and s run
// to 77 digits, and JSON.parse in a JavaScript client rounds them into another
// signature.
type updateCapabilityJSON struct {
	IssuerAddress string       `json:"issuer_address"`
	DIDAddress    string       `json:"did_address"`
	CapID         string       `json:"cap_id"`
	V             *hexutil.Big `json:"v"`
	R             *hexutil.Big `json:"r"`
	S             *hexutil.Big `json:"s"`
}

// MarshalJSON writes v, r and s as 0x hex strings.
func (c UpdateCapability) MarshalJSON() ([]byte, error) {
	if c.Signature == nil || c.Signature.V == nil || c.Signature.R == nil || c.Signature.S == nil {
		return nil, errors.New("update capability: signature v, r, s are required")
	}

	return json.Marshal(updateCapabilityJSON{
		IssuerAddress: c.IssuerAddress, DIDAddress: c.DIDAddress, CapID: c.CapID,
		V: (*hexutil.Big)(c.Signature.V), R: (*hexutil.Big)(c.Signature.R), S: (*hexutil.Big)(c.Signature.S),
	})
}

// UnmarshalJSON reads v, r and s as 0x hex strings.
func (c *UpdateCapability) UnmarshalJSON(b []byte) error {
	var w updateCapabilityJSON
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}

	if w.V == nil || w.R == nil || w.S == nil {
		return errors.New("update capability: signature v, r, s are required")
	}

	*c = UpdateCapability{
		IssuerAddress: w.IssuerAddress, DIDAddress: w.DIDAddress, CapID: w.CapID,
		Signature: &issuer.Signature{V: w.V.ToInt(), R: w.R.ToInt(), S: w.S.ToInt()},
	}

	return nil
}
