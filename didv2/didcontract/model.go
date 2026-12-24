package didcontract

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/pilacorp/go-credential-sdk/didv2/attribute"
	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/ecdsasig"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/didv2/issuer"
)

// DefaultGasLimit is the default gas limit for DID creation transactions.
const DefaultGasLimit = 200000

// Config holds configuration for the DIDContract client.
//
// The RPCURL is optional but required for read operations (GetCapabilityEpoch, GetNonce).
// If not provided, transaction creation can still work with manual nonce/epoch values.
type Config struct {
	// RPCURL is the blockchain RPC endpoint URL for network connectivity.
	// Optional but required for read operations.
	RPCURL string
	// ContractAddress is the address of the DID Registry smart contract.
	// Required and must be a valid hex address.
	ContractAddress string
	// ChainID is the blockchain network chain ID.
	// Required and must be greater than 0.
	ChainID int64
	// GasPrice is the gas price for transactions (in wei).
	// Defaults to 0 for gas-free chains.
	GasPrice *big.Int
	// GasLimit is the gas limit for transactions.
	// Defaults to DefaultGasLimit if not set.
	GasLimit uint64
}

// DocHashHexLength is the required hex length for DocHash (32 bytes = 64 hex chars, optional "0x" prefix).
const DocHashHexLength = 64

// CapIDHexLength is the required hex length for CapID (32 bytes = 64 hex chars, optional "0x" prefix).
const CapIDHexLength = 64

// CreateDIDRequest contains all the data needed to create a DID creation transaction.
//
// This request is used by CreateDIDTx to build and sign a transaction for on-chain DID creation.
type CreateDIDRequest struct {
	// IssuerAddress is the Ethereum address of the Issuer who authorized this DID.
	IssuerAddress string
	// IssuerSig is the issuer signature proving authorization for DID creation.
	IssuerSig *issuer.Signature
	// DocHash is the Keccak256 hash of the canonicalized DID Document.
	// This binds the transaction to the specific document content.
	DocHash string
	// CapID is the capability ID for this specific DID issuance.
	CapID string
	// DIDType specifies the type of DID (People, Item, Location, Activity).
	DIDType did.DIDType
	// Nonce is the transaction nonce for the DID signer account.
	// Must be the current nonce from the blockchain or manually set.
	Nonce uint64
}

// Validate validates the CreateDIDRequest before building a transaction.
//
// Checks:
//   - IssuerAddress is a valid hex address
//   - IssuerSig is non-nil and has non-nil V, R, S
//   - DocHash is valid hex with length 32 bytes (64 hex chars, optional "0x")
//   - CapID is valid hex with length 32 bytes (64 hex chars, optional "0x" prefix)
//   - DIDType is one of the four DID types
//
// Returns an error if any validation fails.
func (r *CreateDIDRequest) Validate() error {
	if r == nil {
		return errors.New("CreateDIDRequest is required")
	}

	if !common.IsHexAddress(r.IssuerAddress) {
		return fmt.Errorf("invalid issuer address: %s", errtext.Quote(r.IssuerAddress))
	}

	if r.IssuerSig == nil {
		return errors.New("issuer signature is required")
	}

	if r.IssuerSig.V == nil || r.IssuerSig.R == nil || r.IssuerSig.S == nil {
		return errors.New("issuer signature V, R, S are required")
	}

	if err := validateSignatureRange("issuer signature", r.IssuerSig); err != nil {
		return err
	}

	if err := validateHex32("docHash", r.DocHash, DocHashHexLength); err != nil {
		return err
	}

	if err := validateHex32("capID", r.CapID, CapIDHexLength); err != nil {
		return err
	}

	return r.DIDType.Validate()
}

// Transaction represents a signed raw transaction ready for blockchain submission.
//
// The SDK creates this transaction but does not submit it. The TxHex must be
// submitted to the blockchain using a Web3 client, API, or other submission method.
type Transaction struct {
	// TxHex is the raw transaction in hex without 0x. Add 0x for
	// eth_sendRawTransaction.
	TxHex string
	// TxHash is the Keccak256 hash of the transaction, used as the transaction identifier.
	TxHash string
}

// SetDocumentHashRequest builds a raw tx for setDocumentHash(signer, docHash, capId, v, r, s).
type SetDocumentHashRequest struct {
	// DIDAddress is sent as the contract's signer argument (0x...). The DID is
	// the transaction's sender.
	DIDAddress string
	// DocHash is the keccak256 hash of canonicalized DID Document (0x... 32 bytes).
	DocHash string
	// CapID is the capability id (0x... 32 bytes).
	CapID string
	// IssuerSig is the issuer signature (v,r,s) over capability payload.
	IssuerSig *issuer.Signature
	// Nonce is tx nonce for txSigner.
	Nonce uint64
}

func (r *SetDocumentHashRequest) Validate() error {
	if r == nil {
		return errors.New("SetDocumentHashRequest is required")
	}
	if !common.IsHexAddress(r.DIDAddress) {
		return fmt.Errorf("invalid did address: %s", errtext.Quote(r.DIDAddress))
	}
	if r.IssuerSig == nil || r.IssuerSig.V == nil || r.IssuerSig.R == nil || r.IssuerSig.S == nil {
		return errors.New("issuer signature V, R, S are required")
	}

	if err := validateSignatureRange("issuer signature", r.IssuerSig); err != nil {
		return err
	}

	if err := validateHex32("docHash", r.DocHash, DocHashHexLength); err != nil {
		return err
	}

	if err := validateHex32("capID", r.CapID, CapIDHexLength); err != nil {
		return err
	}

	return nil
}

// SetDocumentHashByIssuerRequest builds a raw tx for setDocumentHashByIssuer(did, docHash).
type SetDocumentHashByIssuerRequest struct {
	// DIDAddress is the subject DID's ethereum address (0x...).
	DIDAddress string
	// DocHash is the keccak256 hash of canonicalized DID Document (0x... 32 bytes).
	DocHash string
	// Nonce is tx nonce for txSigner.
	Nonce uint64
}

func (r *SetDocumentHashByIssuerRequest) Validate() error {
	if r == nil {
		return errors.New("SetDocumentHashByIssuerRequest is required")
	}
	if !common.IsHexAddress(r.DIDAddress) {
		return fmt.Errorf("invalid did address: %s", errtext.Quote(r.DIDAddress))
	}

	if err := validateHex32("docHash", r.DocHash, DocHashHexLength); err != nil {
		return err
	}
	return nil
}

// SetAttributeRequest builds a raw tx for
// setAttribute(signer, name, value, docHash, capId, v, r, s), sent by the DID
// itself under a CAP_UPDATE its authority signed.
type SetAttributeRequest struct {
	// IssuerAddress is the authority whose capability the tx carries: the DID's
	// issuer, or the DID itself for an issuer updating its own DID. The contract
	// names this argument "signer".
	IssuerAddress string
	// Name is the attribute name, "key/N" or "vm", at most 32 bytes.
	Name string
	// Value is the attribute value.
	Value []byte
	// DocHash is the hash of the new document (0x… 32 bytes).
	DocHash string
	// CapID is the capability id the signature covers (0x… 32 bytes).
	CapID string
	// CapabilitySig is the CAP_UPDATE signature over CapID.
	CapabilitySig *issuer.Signature
	// Nonce is the tx nonce of the DID's address.
	Nonce uint64
}

func (r *SetAttributeRequest) Validate() error {
	if r == nil {
		return errors.New("SetAttributeRequest is required")
	}
	if !common.IsHexAddress(r.IssuerAddress) {
		return fmt.Errorf("invalid issuer address: %s", errtext.Quote(r.IssuerAddress))
	}
	if r.CapabilitySig == nil || r.CapabilitySig.V == nil || r.CapabilitySig.R == nil || r.CapabilitySig.S == nil {
		return errors.New("capability signature V, R, S are required")
	}
	if err := validateSignatureRange("capability signature", r.CapabilitySig); err != nil {
		return err
	}
	if err := validateAttribute(r.Name, r.Value); err != nil {
		return err
	}
	if err := validateHex32("docHash", r.DocHash, DocHashHexLength); err != nil {
		return err
	}

	return validateHex32("capID", r.CapID, CapIDHexLength)
}

// SetAttributeByIssuerRequest builds a raw tx for
// setAttributeByIssuer(did, name, value, docHash), sent by the issuer.
type SetAttributeByIssuerRequest struct {
	// DIDAddress is the DID's ethereum address (0x…).
	DIDAddress string
	// Name is the attribute name, "key/N" or "vm", at most 32 bytes.
	Name string
	// Value is the attribute value.
	Value []byte
	// DocHash is the hash of the new document (0x… 32 bytes).
	DocHash string
	// Nonce is the tx nonce of the issuer's address.
	Nonce uint64
}

func (r *SetAttributeByIssuerRequest) Validate() error {
	if r == nil {
		return errors.New("SetAttributeByIssuerRequest is required")
	}
	if !common.IsHexAddress(r.DIDAddress) {
		return fmt.Errorf("invalid did address: %s", errtext.Quote(r.DIDAddress))
	}
	if err := validateAttribute(r.Name, r.Value); err != nil {
		return err
	}

	return validateHex32("docHash", r.DocHash, DocHashHexLength)
}

// validateAttribute refuses what the contract would take and did-registrar
// would then refuse: an empty or over-long name, an empty value.
func validateAttribute(name string, value []byte) error {
	if name == "" {
		return errors.New("attribute name is required")
	}
	if _, err := attribute.NameToBytes32(name); err != nil {
		return err
	}
	if len(value) == 0 {
		return errors.New("attribute value is required")
	}

	return nil
}

// validateHex32 is the one check every request holds a docHash and a capID to:
// 32 bytes of hex, with or without "0x".
func validateHex32(field, value string, want int) error {
	digits := strings.TrimPrefix(value, "0x")
	if len(digits) != want {
		return fmt.Errorf("invalid %s length: expected %d hex chars (32 bytes), got %d", field, want, len(digits))
	}

	if _, err := hex.DecodeString(digits); err != nil {
		return fmt.Errorf("invalid %s: not hex", field)
	}

	return nil
}

// validateSignatureRange holds V, R and S to what the contract recovers: V is
// 27 or 28, R and S are in [1, n-1] (anything from n up fits the 32 bytes the
// builder writes but recovers to no one), and S is low, as the contract requires.
func validateSignatureRange(which string, sig *issuer.Signature) error {
	if v := sig.V; !v.IsUint64() || (v.Uint64() != 27 && v.Uint64() != 28) {
		return fmt.Errorf("%s V must be 27 or 28, got %.32s", which, v.String())
	}
	if !ecdsasig.InScalarRange(sig.R) || !ecdsasig.InScalarRange(sig.S) {
		return fmt.Errorf("%s R and S must be in [1, n-1]", which)
	}
	// The contract recovers with OpenZeppelin's ECDSA.recover, which reverts
	// on an s above n/2, with the nonce spent.
	if !ecdsasig.IsLowS(sig.S) {
		return fmt.Errorf("%s S must be at most n/2: the contract refuses a high-S signature", which)
	}

	return nil
}

// Validate validates the Config to ensure required fields are present and valid.
//
// Checks:
//   - ContractAddress is a valid hex address (required)
//   - ChainID is greater than 0 (required)
//   - RPCURL is optional; without it read operations return an error
//
// Returns an error if validation fails.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config is required")
	}

	if !common.IsHexAddress(c.ContractAddress) {
		return errors.New("contract address is required")
	}

	if c.ChainID <= 0 {
		return errors.New("chain ID must be greater than 0, it's required")
	}

	return nil
}

// Standardize sets default values for optional Config fields.
//
// Sets:
//   - GasLimit to DefaultGasLimit if not set
//   - GasPrice to 0 (gas-free) if not set
func (c *Config) Standardize() {
	if c.GasLimit == 0 {
		c.GasLimit = DefaultGasLimit
	}

	if c.GasPrice == nil {
		c.GasPrice = new(big.Int)
	}
}
