package issuer

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/ecdsasig"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
)

// CapCreateAction is the action string used in issuer signature payloads.
const CapCreateAction = "CAP_CREATE"

// CapUpdateAction is the action string of the capability a DID's own
// setAttribute and setDocumentHash carry. The contract checks it, not
// CapCreateAction: a creation signature is refused for an update.
const CapUpdateAction = "CAP_UPDATE"

// CapIDLength is the byte length of a capability ID (32 bytes = 64 hex characters + "0x" prefix = 66 total).
const CapIDLength = 32

// DefaultEpoch is the default capability epoch value (0).
const DefaultEpoch = 0

// IssueDIDPayload contains all the information needed to create an issuer signature.
//
// The payload is used to build an EIP-191 compliant message that is signed by the Issuer.
// This signature proves the Issuer's authorization to create a specific DID.
//
// Capability-based revocation:
//   - CapID: Unique identifier for this specific issuance. Can be revoked individually.
//   - Epoch: Global epoch for all signatures from this Issuer. Changing epoch revokes all previous signatures.
type IssueDIDPayload struct {
	// ContractAddress is the address of the DID Registry smart contract.
	ContractAddress string `json:"contract_address"`
	// IssuerAddress is the Ethereum address of the Issuer.
	IssuerAddress string `json:"issuer_address"`
	// DidAddress is the Ethereum address of the DID being issued.
	DidAddress string `json:"did_address"`
	// DidType specifies the type of DID (People, Item, Location, Activity).
	DidType did.DIDType `json:"did_type"`
	// CapID is a 32-byte capability ID for this specific issuance (hex string with "0x" prefix).
	// Required: make one with GenerateCapID, and send the same one in the transaction.
	CapID string `json:"cap_id"`
	// Epoch is the capability epoch for issuer signature validation.
	// Defaults to 0 if not set. Can be synced from blockchain.
	Epoch uint64 `json:"epoch"`
}

// Signature represents an ECDSA signature with R, S, V components.
//
// This is the format used for issuer signatures in DID creation transactions.
// The signature is created by signing an EIP-191 payload with the Issuer's private key.
type Signature struct {
	// V is the recovery ID (27 or 28 for Ethereum).
	V *big.Int
	// R is the first 32 bytes of the signature.
	R *big.Int
	// S is the second 32 bytes of the signature.
	S *big.Int
}

// Validate validates the IssueDIDPayload to ensure all required fields are present and valid.
//
// Checks:
//   - ContractAddress is a valid hex address
//   - IssuerAddress is a valid hex address
//   - DidAddress is a valid hex address
//   - DidType is one of the four DID types
//   - CapID is exactly 66 characters (32 bytes in hex with "0x" prefix)
//
// Returns an error if any validation fails.
func (p *IssueDIDPayload) Validate() error {
	if p == nil {
		return fmt.Errorf("issue DID payload is required")
	}

	if !common.IsHexAddress(p.ContractAddress) {
		return fmt.Errorf("invalid contract address: %s", errtext.Quote(p.ContractAddress))
	}

	if !common.IsHexAddress(p.IssuerAddress) {
		return fmt.Errorf("invalid issuer address: %s", errtext.Quote(p.IssuerAddress))
	}

	if !common.IsHexAddress(p.DidAddress) {
		return fmt.Errorf("invalid did address: %s", errtext.Quote(p.DidAddress))
	}

	if err := p.DidType.Validate(); err != nil {
		return err
	}

	return validateCapID(p.CapID)
}

// signatureFromBytes parses a raw 65-byte signature, [R (32 bytes)][S (32
// bytes)][V (1 byte)], into R, S, V, through ecdsasig.NormalizeSignature: V as
// 27 or 28 and a high S folded to the low one, which the contract's
// ECDSA.recover requires.
func signatureFromBytes(sig []byte) (*Signature, error) {
	normalized, err := ecdsasig.NormalizeSignature(sig)
	if err != nil {
		return nil, err
	}

	return &Signature{
		V: new(big.Int).SetUint64(uint64(normalized[64])),
		R: new(big.Int).SetBytes(normalized[:32]),
		S: new(big.Int).SetBytes(normalized[32:64]),
	}, nil
}

// UpdateCapabilityPayload is what an authority signs to let a DID send its own
// document updates (setAttribute, setDocumentHash).
//
// The capability names no document and no nonce. It covers every later update
// of that DID until the authority revokes CapID or bumps its epoch; mint a fresh
// CapID per update and revoke it after use if each update must be approved on
// its own.
type UpdateCapabilityPayload struct {
	// ContractAddress is the DID Registry the capability is valid on.
	ContractAddress string `json:"contract_address"`
	// IssuerAddress is the authority signing the capability. The transaction
	// names it as its signer argument.
	IssuerAddress string `json:"issuer_address"`
	// DidAddress is the DID that will send the update, its tx sender.
	DidAddress string `json:"did_address"`
	// CapID is the 32-byte capability id ("0x" + 64 hex digits).
	CapID string `json:"cap_id"`
	// Epoch is IssuerAddress's current capability epoch on that contract.
	Epoch uint64 `json:"epoch"`
}

// Validate checks the addresses and the CapID length.
func (p *UpdateCapabilityPayload) Validate() error {
	if p == nil {
		return fmt.Errorf("update capability payload is required")
	}

	if !common.IsHexAddress(p.ContractAddress) {
		return fmt.Errorf("invalid contract address: %s", errtext.Quote(p.ContractAddress))
	}

	if !common.IsHexAddress(p.IssuerAddress) {
		return fmt.Errorf("invalid issuer address: %s", errtext.Quote(p.IssuerAddress))
	}

	if !common.IsHexAddress(p.DidAddress) {
		return fmt.Errorf("invalid did address: %s", errtext.Quote(p.DidAddress))
	}

	return validateCapID(p.CapID)
}

// validateCapID is the one rule both capabilities hold their id to: "0x" and 32
// bytes of hex, the bytes32 the contract reads it as.
func validateCapID(capID string) error {
	if len(capID) != CapIDLength*2+2 || !strings.HasPrefix(capID, "0x") {
		return fmt.Errorf("invalid cap id: expected 0x and %d hex digits", CapIDLength*2)
	}

	if _, err := hex.DecodeString(capID[2:]); err != nil {
		return fmt.Errorf("invalid cap id: not hex")
	}

	return nil
}
