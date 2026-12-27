// Package didcontract provides functionality for interacting with the DID Registry smart contract.
//
// This package handles:
//   - Building transaction data for creating DIDs on-chain
//   - Signing transactions to create raw transactions
//   - Querying contract state (epoch, nonce)
//
// The SDK does not submit transactions to the blockchain. It only creates raw
// transactions that must be submitted separately.
package didcontract

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/pilacorp/go-credential-sdk/didv2/attribute"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/ecdsasig"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/rpccall"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

//go:embed did_registry_smc_abi.json
var smcABIJSON []byte

var (
	parsedABI    abi.ABI
	parseABIOnce sync.Once
	errParseABI  error
)

// loadABI loads and parses the DID Registry smart contract ABI exactly once.
//
// The ABI is embedded at compile time and parsed lazily on first use.
// Returns the parsed ABI or an error if parsing fails.
func loadABI() (abi.ABI, error) {
	parseABIOnce.Do(func() {
		type hardhatArtifact struct {
			ABI json.RawMessage `json:"abi"`
		}
		var artifact hardhatArtifact
		if err := json.Unmarshal(smcABIJSON, &artifact); err != nil {
			errParseABI = fmt.Errorf("failed to unmarshal artifact JSON: %w", err)
			return
		}
		parsedABI, errParseABI = abi.JSON(strings.NewReader(string(artifact.ABI)))
	})

	return parsedABI, errParseABI
}

// errNotInitialized is what a Contract not made by NewContract answers.
var errNotInitialized = errors.New("didcontract: contract client is not initialized: make it with NewContract")

// Contract is a client for interacting with the DID Registry smart contract.
//
// It provides methods for:
//   - Creating signed transactions for DID creation
//   - Querying contract state (capability epoch, nonce)
//
// The RPC client is optional. If not available, read operations will fail
// but transaction creation can still work with manual nonce/epoch values.
type Contract struct {
	contract  *bind.BoundContract
	rpcClient *ethclient.Client
	// dialErr says why rpcClient is nil; read operations return it.
	dialErr error
	cfg     *Config
}

// NewContract creates a new Contract client for the DID Registry smart contract.
//
// The config parameter must contain a valid contract address and chain ID.
// The RPC URL is optional but required for read operations (GetCapabilityEpoch, GetNonce).
// If RPC connection fails, the client is still created but read operations will fail.
// A ws, wss or ipc URL is connected here, which ends after at most 30 seconds.
// The config is copied: it is not written to, and a later change to it has no effect.
//
// Returns a Contract instance or an error if configuration is invalid or ABI loading fails.
func NewContract(cfg *Config) (*Contract, error) {
	return NewContractContext(context.Background(), cfg)
}

// NewContractContext is NewContract with a context whose deadline bounds the RPC
// dial instead of the 30 seconds. The context is not used after the dial.
func NewContractContext(ctx context.Context, cfg *Config) (*Contract, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	// The client keeps its own copy: the caller may go on using theirs.
	own := *cfg
	if own.GasPrice != nil {
		own.GasPrice = new(big.Int).Set(own.GasPrice)
	}
	cfg = &own
	cfg.Standardize()

	// Load the ABI first, so that no dialled client is left open on its error.
	contractABI, err := loadABI()
	if err != nil {
		return nil, err
	}

	// A failed dial is not an error here: transactions are still built offline,
	// and read operations report dialErr when they are called.
	var dialErr error
	var client *ethclient.Client
	if cfg.RPCURL == "" {
		dialErr = errors.New("no RPC URL is configured")
	} else if dialErr = rpccall.CheckURL(cfg.RPCURL); dialErr == nil {
		dialCtx, cancel := rpccall.Context(ctx)
		defer cancel()
		client, err = ethclient.DialContext(dialCtx, cfg.RPCURL)
		dialErr = rpccall.Error(err)
	}

	contract := bind.NewBoundContract(common.HexToAddress(cfg.ContractAddress), contractABI, client, client, nil)

	return &Contract{
		contract:  contract,
		rpcClient: client,
		dialErr:   dialErr,
		cfg:       cfg,
	}, nil
}

// Close closes the underlying RPC client. It is safe to call on a Contract
// whose RPC client is nil (e.g. when the dial failed at construction).
func (e *Contract) Close() {
	if e.rpcClient != nil {
		e.rpcClient.Close()
	}
}

// CreateDIDTx creates a signed raw transaction for creating a DID on-chain.
//
// This method:
//   - Validates the request parameters
//   - Builds the transaction data according to the smart contract ABI
//   - Signs the transaction using the provided txSigner
//   - Serializes the transaction to raw hex format
//
// The SDK does not submit the transaction. The returned Transaction.TxHex
// must be submitted to the blockchain separately.
//
// The ctx parameter is used for transaction signing context.
// The req parameter contains all the data needed for DID creation.
// The txSigner parameter must be a valid SignerProvider with the DID's private key.
//
// Returns a Transaction containing the raw transaction hex and transaction hash,
// or an error if transaction creation fails.
func (e *Contract) CreateDIDTx(ctx context.Context, req *CreateDIDRequest, txSigner signer.SignerProvider) (*Transaction, error) {
	if e == nil || e.cfg == nil {
		return nil, errNotInitialized
	}
	if txSigner == nil {
		return nil, fmt.Errorf("tx signer is required")
	}

	if req == nil {
		return nil, fmt.Errorf("CreateDIDRequest is required")
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	// 1. Prepare Auth
	auth, err := e.getTransactOpts(ctx, txSigner, req.Nonce)
	if err != nil {
		return nil, err
	}

	// 2. Parse Hex Inputs
	docHashBytes, err := hexToBytes32(req.DocHash)
	if err != nil {
		return nil, fmt.Errorf("invalid docHash: %w", err)
	}
	capIdBytes, err := hexToBytes32(req.CapID)
	if err != nil {
		return nil, fmt.Errorf("invalid capId: %w", err)
	}

	// 3. Prepare Signature Components
	v := uint8(req.IssuerSig.V.Uint64())
	r := bytesToBytes32(req.IssuerSig.R.Bytes())
	s := bytesToBytes32(req.IssuerSig.S.Bytes())

	// 4. Build Transaction
	// createDID(address,uint8,bytes32,bytes32,uint8,bytes32,bytes32)
	tx, err := e.contract.Transact(
		auth,
		"createDID",
		common.HexToAddress(req.IssuerAddress),
		uint8(req.DIDType),
		docHashBytes,
		capIdBytes,
		v,
		r,
		s,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to generate createDID Tx: %w", err)
	}

	return serializeTx(tx)
}

// SetDocumentHashTx creates a signed raw transaction for setDocumentHash.
//
// This method validates that:
//   - Hash(document) is computed by caller and passed via req.DocHash
//   - The tx is signed by txSigner (the DID owner)
//   - IssuerSig authorizes the update (capability flow)
//
// Deprecated: did-registrar refuses setDocumentHash for a document update,
// because it carries no attribute to rebuild the document from. Use
// SetAttributeByIssuerTx, or, for an update the DID signs itself, SetAttributeTx.
func (e *Contract) SetDocumentHashTx(ctx context.Context, req *SetDocumentHashRequest, txSigner signer.SignerProvider) (*Transaction, error) {
	if e == nil || e.cfg == nil {
		return nil, errNotInitialized
	}
	if txSigner == nil {
		return nil, fmt.Errorf("tx signer is required")
	}
	if req == nil {
		return nil, fmt.Errorf("SetDocumentHashRequest is required")
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	auth, err := e.getTransactOpts(ctx, txSigner, req.Nonce)
	if err != nil {
		return nil, err
	}

	docHashBytes, err := hexToBytes32(req.DocHash)
	if err != nil {
		return nil, fmt.Errorf("invalid docHash: %w", err)
	}
	capIdBytes, err := hexToBytes32(req.CapID)
	if err != nil {
		return nil, fmt.Errorf("invalid capId: %w", err)
	}

	v := uint8(req.IssuerSig.V.Uint64())
	r := bytesToBytes32(req.IssuerSig.R.Bytes())
	s := bytesToBytes32(req.IssuerSig.S.Bytes())

	tx, err := e.contract.Transact(
		auth,
		"setDocumentHash",
		common.HexToAddress(req.DIDAddress),
		docHashBytes,
		capIdBytes,
		v,
		r,
		s,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to generate setDocumentHash Tx: %w", err)
	}

	return serializeTx(tx)
}

// SetDocumentHashByIssuerTx creates a signed raw transaction for setDocumentHashByIssuer.
//
// The tx must be signed by the issuer (txSigner).
//
// Deprecated: did-registrar refuses setDocumentHashByIssuer for a document
// update, because it carries no attribute to rebuild the document from. Use
// SetAttributeByIssuerTx.
func (e *Contract) SetDocumentHashByIssuerTx(ctx context.Context, req *SetDocumentHashByIssuerRequest, txSigner signer.SignerProvider) (*Transaction, error) {
	if e == nil || e.cfg == nil {
		return nil, errNotInitialized
	}
	if txSigner == nil {
		return nil, fmt.Errorf("tx signer is required")
	}
	if req == nil {
		return nil, fmt.Errorf("SetDocumentHashByIssuerRequest is required")
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	auth, err := e.getTransactOpts(ctx, txSigner, req.Nonce)
	if err != nil {
		return nil, err
	}

	docHashBytes, err := hexToBytes32(req.DocHash)
	if err != nil {
		return nil, fmt.Errorf("invalid docHash: %w", err)
	}

	tx, err := e.contract.Transact(
		auth,
		"setDocumentHashByIssuer",
		common.HexToAddress(req.DIDAddress),
		docHashBytes,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to generate setDocumentHashByIssuer Tx: %w", err)
	}

	return serializeTx(tx)
}

// SetAttributeTx creates a signed raw transaction for
//
//	setAttribute(signer, name, value, docHash, capId, v, r, s)
//
// signed by the DID itself (txSigner). The capability (req.CapID,
// req.CapabilitySig) is a CAP_UPDATE signed by req.IssuerAddress; see
// issuer.GenerateUpdateCapabilitySignature.
func (e *Contract) SetAttributeTx(ctx context.Context, req *SetAttributeRequest, txSigner signer.SignerProvider) (*Transaction, error) {
	if e == nil || e.cfg == nil {
		return nil, errNotInitialized
	}
	if txSigner == nil {
		return nil, fmt.Errorf("tx signer is required")
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	auth, err := e.getTransactOpts(ctx, txSigner, req.Nonce)
	if err != nil {
		return nil, err
	}

	auth.GasLimit = e.attributeGasLimit(req.Value)

	docHashBytes, err := hexToBytes32(req.DocHash)
	if err != nil {
		return nil, fmt.Errorf("invalid docHash: %w", err)
	}
	capIDBytes, err := hexToBytes32(req.CapID)
	if err != nil {
		return nil, fmt.Errorf("invalid capId: %w", err)
	}

	name, err := attribute.NameToBytes32(req.Name)
	if err != nil {
		return nil, err
	}

	tx, err := e.contract.Transact(
		auth,
		"setAttribute",
		common.HexToAddress(req.IssuerAddress),
		name,
		req.Value,
		docHashBytes,
		capIDBytes,
		uint8(req.CapabilitySig.V.Uint64()),
		bytesToBytes32(req.CapabilitySig.R.Bytes()),
		bytesToBytes32(req.CapabilitySig.S.Bytes()),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to build or sign the transaction: %w", err)
	}

	return serializeTx(tx)
}

// SetAttributeByIssuerTx creates a signed raw transaction for
//
//	setAttributeByIssuer(did, name, value, docHash)
//
// signed by the DID's issuer (txSigner).
func (e *Contract) SetAttributeByIssuerTx(ctx context.Context, req *SetAttributeByIssuerRequest, txSigner signer.SignerProvider) (*Transaction, error) {
	if e == nil || e.cfg == nil {
		return nil, errNotInitialized
	}
	if txSigner == nil {
		return nil, fmt.Errorf("tx signer is required")
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	auth, err := e.getTransactOpts(ctx, txSigner, req.Nonce)
	if err != nil {
		return nil, err
	}

	auth.GasLimit = e.attributeGasLimit(req.Value)

	docHashBytes, err := hexToBytes32(req.DocHash)
	if err != nil {
		return nil, fmt.Errorf("invalid docHash: %w", err)
	}

	name, err := attribute.NameToBytes32(req.Name)
	if err != nil {
		return nil, err
	}

	tx, err := e.contract.Transact(
		auth,
		"setAttributeByIssuer",
		common.HexToAddress(req.DIDAddress),
		name,
		req.Value,
		docHashBytes,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to build or sign the transaction: %w", err)
	}

	return serializeTx(tx)
}

// GetCapabilityEpoch retrieves the current capability epoch for an issuer from the blockchain.
//
// The capability epoch is used to validate issuer signatures. Issuers can revoke
// all previous signatures by incrementing the epoch on-chain.
//
// Without a deadline of ctx the read ends after at most 30 seconds.
// The signerAddr parameter is the Ethereum address of the Issuer.
//
// Requires a valid RPC client. Returns the current epoch or an error if the query fails.
func (e *Contract) GetCapabilityEpoch(ctx context.Context, signerAddr string) (uint64, error) {
	if e == nil || e.cfg == nil {
		return 0, errNotInitialized
	}
	if !common.IsHexAddress(signerAddr) {
		return 0, fmt.Errorf("invalid signer address: %s", errtext.Quote(signerAddr))
	}

	if e.rpcClient == nil {
		return 0, fmt.Errorf("RPC client is not available: %w", e.dialErr)
	}

	ctx, cancel := rpccall.Context(ctx)
	defer cancel()

	var out []interface{}
	err := e.contract.Call(&bind.CallOpts{Context: ctx}, &out, "getCapabilityEpoch", common.HexToAddress(signerAddr))
	if err != nil {
		return 0, fmt.Errorf("contract call failed: %w", rpccall.Error(err))
	}

	if len(out) == 0 {
		return 0, errors.New("contract returned no data")
	}

	epoch, ok := out[0].(uint64)
	if !ok {
		return 0, fmt.Errorf("unexpected output type: %T", out[0])
	}

	return epoch, nil
}

// GetNonce retrieves the current transaction nonce for an address from the blockchain.
//
// The nonce is a sequential number that ensures each transaction is unique.
// It must be incremented for each new transaction from the same address.
//
// Without a deadline of ctx the read ends after at most 30 seconds.
// The address parameter is the Ethereum address to query the nonce for.
//
// Requires a valid RPC client. Returns the current nonce or an error if the query fails.
func (e *Contract) GetNonce(ctx context.Context, address common.Address) (uint64, error) {
	if e == nil || e.cfg == nil {
		return 0, errNotInitialized
	}
	if e.rpcClient == nil {
		return 0, fmt.Errorf("failed to get nonce: RPC client is not available: %w", e.dialErr)
	}

	ctx, cancel := rpccall.Context(ctx)
	defer cancel()

	nonce, err := e.rpcClient.PendingNonceAt(ctx, address)
	if err != nil {
		return 0, fmt.Errorf("failed to get nonce: %w", rpccall.Error(err))
	}

	return nonce, nil
}

// perValueByteGas is what one byte of an attribute value costs setAttribute:
// calldata, the copy into memory and the event data, with headroom.
const perValueByteGas = 40

// attributeGasLimit grows with the value. A "vm" bundle keeps every revoked
// method, so a flat limit runs out after enough rotations; the tx then reverts
// and its nonce is spent. At the default gas price of 0 the headroom is free.
func (e *Contract) attributeGasLimit(value []byte) uint64 {
	return e.cfg.GasLimit + perValueByteGas*uint64(len(value))
}

// getTransactOpts creates transaction authorization options for signing.
//
// This is an internal method that sets up the transaction signer function
// using EIP-155 signing with the provided chain ID.
func (e *Contract) getTransactOpts(ctx context.Context, provider signer.SignerProvider, nonce uint64) (*bind.TransactOpts, error) {
	fromAddress := common.HexToAddress(provider.GetAddress())
	signerFn := func(addr common.Address, tx *types.Transaction) (*types.Transaction, error) {
		eip155Signer := types.NewEIP155Signer(big.NewInt(e.cfg.ChainID))
		h := eip155Signer.Hash(tx)
		sig, err := provider.Sign(h.Bytes())
		if err != nil {
			return nil, err
		}

		// WithSignature reads v as the recovery id 0 or 1, and the node and
		// did-registrar refuse a high s (homestead rule). A provider may write
		// v as 27/28, and one backed by an HSM or a cloud KMS may return a
		// high s: normalise both, then pass v as 0 or 1.
		sig, err = ecdsasig.NormalizeSignature(sig)
		if err != nil {
			return nil, fmt.Errorf("tx signer: %w", err)
		}
		sig[64] -= 27

		return tx.WithSignature(eip155Signer, sig)
	}

	return &bind.TransactOpts{
		From:     fromAddress,
		Nonce:    new(big.Int).SetUint64(nonce),
		Value:    big.NewInt(0),
		GasLimit: e.cfg.GasLimit,
		GasPrice: e.cfg.GasPrice,
		Context:  ctx,
		Signer:   signerFn,
		NoSend:   true, // We are returning the raw TX, not sending it immediately
	}, nil
}

// hexToBytes32 decodes a hex string into a 32-byte array.
//
// The input can include or omit the "0x" prefix.
// Returns an error if the hex string is invalid or not exactly 32 bytes.
func hexToBytes32(s string) ([32]byte, error) {
	s = strings.TrimPrefix(s, "0x")
	b, err := hex.DecodeString(s)
	if err != nil {
		return [32]byte{}, err
	}
	if len(b) != 32 {
		return [32]byte{}, fmt.Errorf("length must be 32 bytes, got %d", len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out, nil
}

// bytesToBytes32 converts a byte slice to a 32-byte array.
//
// For Ethereum signatures (R/S components), the bytes are right-aligned.
// If the input is longer than 32 bytes, it is truncated from the left.
func bytesToBytes32(in []byte) [32]byte {
	var out [32]byte
	if len(in) > 32 {
		// Truncate if too long (unlikely for standard R/S but safe to handle)
		copy(out[:], in[len(in)-32:])
	} else {
		// Right-align (standard for numbers, though R/S usually come as exactly 32 bytes)
		copy(out[32-len(in):], in)
	}
	return out
}

// serializeTx serializes a transaction to RLP-encoded hex format and computes its hash.
//
// The transaction is encoded using RLP (Recursive Length Prefix) encoding,
// which is the standard format for Ethereum transactions.
// Returns a Transaction with the hex-encoded transaction and its hash.
func serializeTx(tx *types.Transaction) (*Transaction, error) {
	var buf bytes.Buffer

	if err := rlp.Encode(&buf, tx); err != nil {
		return nil, fmt.Errorf("failed to serialize transaction: %w", err)
	}

	return &Transaction{
		TxHex:  hex.EncodeToString(buf.Bytes()),
		TxHash: tx.Hash().Hex(),
	}, nil
}
