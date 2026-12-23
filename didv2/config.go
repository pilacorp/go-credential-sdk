package didv2

import (
	"slices"
	"strings"

	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

// Default configuration constants for the DID V2 SDK.
//
// These values can be overridden using configuration options when creating
// a DIDGenerator instance.
const (
	// DefaultRPC is the default RPC endpoint URL for blockchain connectivity.
	DefaultRPC = "https://rpc-new.pila.vn"
	// DefaultChainID is the default chain ID for the blockchain network.
	DefaultChainID = int64(704)
	// DefaultDIDSMCAddress is the default address of the DID Registry smart contract.
	DefaultDIDSMCAddress = "0x75e7b09a24bce5a921babe27b62ec7bfe2230d6a"
	// DefaultMethod is the default DID method identifier (e.g., "did:nda").
	DefaultMethod = "did:nda"
)

// DIDConfig holds configuration for DID operations.
//
// Configuration can be set via functional options when creating a DIDGenerator,
// or passed directly to individual operations.
//
// Important notes:
//   - Epoch defaults to 0 if not set
//   - CapID is automatically generated if empty
//   - IssuerSigner is required for creating issuer signatures
//   - DIDSigner is required for signing transactions
//   - SyncEpoch and SyncNonce require a valid, accessible RPC URL
type DIDConfig struct {
	// RPC is the blockchain RPC endpoint URL for network connectivity.
	RPC string
	// ChainID is the blockchain network chain ID.
	ChainID int64
	// DIDSMCAddr is the address of the DID Registry smart contract.
	DIDSMCAddr string
	// Method is the DID method identifier (e.g., "did:nda").
	Method string
	// IssuerSigner is the signer provider for the Issuer (creates issuer signatures).
	// Required for generating issuer signatures.
	IssuerSigner signer.SignerProvider
	// DIDSigner is the signer provider for the DID (signs transactions).
	// Required for creating and signing transactions.
	DIDSigner signer.SignerProvider
	// Nonce is the transaction nonce for the DID signer account.
	// Defaults to 0 if not set. Can be synced from blockchain if SyncNonce is true.
	Nonce uint64
	// Epoch is the capability epoch for issuer signature validation.
	// Defaults to 0 if not set. Can be synced from blockchain if SyncEpoch is true.
	Epoch uint64
	// CapID is the capability ID for this specific DID issuance.
	// Automatically generated if empty.
	CapID string
	// SyncEpoch enables automatic synchronization of epoch from the blockchain.
	// Requires a valid, accessible RPC URL. If RPC is invalid, set to false and use manual epoch.
	SyncEpoch bool
	// SyncNonce enables automatic synchronization of nonce from the blockchain.
	// Requires a valid, accessible RPC URL. If RPC is invalid, set to false and use manual nonce.
	SyncNonce bool
	// ExtraVMs are verification methods published alongside the DID's secp256k1
	// key at #key-1.
	ExtraVMs []did.VerificationMethodSpec
	// EnableP256VM publishes the P-256 key at #key-2. Off by default. Only
	// GenerateDID reads it: see WithP256VerificationMethod.
	EnableP256VM bool
	// EnableSecp256k1JsonWebKeyVM publishes the secp256k1 key of #key-1 again
	// at #key-3, as a JsonWebKey. Off by default.
	EnableSecp256k1JsonWebKeyVM bool
}

// DIDOption is a functional option type for configuring DIDGenerator.
type DIDOption func(*DIDConfig)

// WithRPC sets the RPC endpoint URL for blockchain connectivity.
//
// Passed to a Generate… call, it applies to that call only. A call that reads
// the chain (WithSyncEpoch or WithSyncNonce) then opens its own client to this
// RPC and closes it before returning; only the deadline of the call's context
// bounds that dial. A call that reads nothing does not dial.
//
// An error of a call that reads the chain can contain this URL, or the node's
// answer, unchanged.
func WithRPC(rpc string) DIDOption {
	return func(c *DIDConfig) { c.RPC = rpc }
}

// WithDIDChainID sets the blockchain chain ID. Passed to a Generate… call, it
// sets the EIP-155 chain ID that call's transaction is signed for.
func WithDIDChainID(chainID int64) DIDOption {
	return func(c *DIDConfig) { c.ChainID = chainID }
}

// WithDIDAddressSMC sets the DID Registry smart contract address. Passed to a
// Generate… call, it sets both that call's transaction target and the contract
// address in its issuer signature payload.
func WithDIDAddressSMC(addr string) DIDOption {
	return func(c *DIDConfig) { c.DIDSMCAddr = addr }
}

// WithMethod sets the DID method identifier (e.g., "did:nda").
func WithMethod(method string) DIDOption {
	return func(c *DIDConfig) { c.Method = method }
}

// WithEpoch sets the capability epoch manually.
//
// If not set, defaults to 0. Use WithSyncEpoch(true) to automatically
// sync from blockchain (requires valid RPC URL).
func WithEpoch(epoch uint64) DIDOption {
	return func(c *DIDConfig) { c.Epoch = epoch }
}

// WithIssuerSignerProvider sets the signer provider for the Issuer.
//
// The IssuerSigner is used to create issuer signatures that authorize DID issuance.
// This is required for generating issuer signatures.
func WithIssuerSignerProvider(p signer.SignerProvider) DIDOption {
	return func(c *DIDConfig) { c.IssuerSigner = p }
}

// WithDIDSignerProvider sets the signer provider for the DID.
//
// The DIDSigner is used to sign transactions for creating DIDs on-chain.
// This is required for creating and signing transactions.
func WithDIDSignerProvider(p signer.SignerProvider) DIDOption {
	return func(c *DIDConfig) { c.DIDSigner = p }
}

// WithSyncEpoch enables automatic synchronization of epoch from the blockchain.
//
// Requires a valid, accessible RPC URL. If RPC is invalid or unavailable,
// set to false and use WithEpoch() to set the epoch manually (default is 0).
func WithSyncEpoch(sync bool) DIDOption {
	return func(c *DIDConfig) { c.SyncEpoch = sync }
}

// WithSyncNonce enables automatic synchronization of nonce from the blockchain.
//
// Requires a valid, accessible RPC URL. If RPC is invalid or unavailable,
// set to false and the nonce will default to 0.
func WithSyncNonce(sync bool) DIDOption {
	return func(c *DIDConfig) { c.SyncNonce = sync }
}

// WithNonce sets the transaction nonce manually.
//
// Use this when nonce management lives outside the SDK (e.g. a per-sender
// nonce locker in the caller service that hands out monotonic values across
// concurrent tx-builders). Setting Nonce explicitly takes precedence over
// the default zero value; SyncNonce, when also enabled, will still override
// this with a freshly fetched on-chain value.
func WithNonce(nonce uint64) DIDOption {
	return func(c *DIDConfig) { c.Nonce = nonce }
}

// WithCapID sets the capability ID for this DID issuance.
//
// If not set, a random CapID is automatically generated.
func WithCapID(capID string) DIDOption {
	return func(c *DIDConfig) { c.CapID = capID }
}

// WithVerificationMethods publishes extra verification methods in the DID document.
// Each must have its Controller set, normally to the DID being created: an empty one
// is refused, not filled in.
func WithVerificationMethods(specs ...did.VerificationMethodSpec) DIDOption {
	return func(c *DIDConfig) { c.ExtraVMs = append(c.ExtraVMs, specs...) }
}

// WithP256VerificationMethod publishes the DID's P-256 key at #key-2, so the
// document then carries two verification methods (two attribute records).
//
// Only GenerateDID does this. GenerateDIDTX has no P-256 key, so the option has
// no effect there: pass the method with WithVerificationMethods.
//
// #key-2 has the private key of #key-1 and is not linked to it: when that key
// leaks, revoke both.
func WithP256VerificationMethod() DIDOption {
	return func(c *DIDConfig) { c.EnableP256VM = true }
}

// WithSecp256k1JsonWebKeyVerificationMethod publishes the DID's secp256k1 key a
// second time, at #key-3, as a JsonWebKey method with the key in publicKeyJwk:
// the form VC-JOSE-COSE §4.2 requires when the key comes from a controlled
// identifier document, such as a DID document. #key-1 keeps the key as
// publicKeyHex. It works in GenerateDID and GenerateDIDTX.
//
// The two methods share one state: revoking either revokes both. To retire one
// form only, remove its purposes with RemoveVerificationMethodPurposes, once
// another method is listed for each.
func WithSecp256k1JsonWebKeyVerificationMethod() DIDOption {
	return func(c *DIDConfig) { c.EnableSecp256k1JsonWebKeyVM = true }
}

// WithDIDConfig sets the complete DID configuration from a DIDConfig struct.
func WithDIDConfig(config *DIDConfig) DIDOption {
	return func(c *DIDConfig) {
		c.RPC = config.RPC
		c.ChainID = config.ChainID
		c.DIDSMCAddr = strings.ToLower(config.DIDSMCAddr)
		c.Method = config.Method
		c.IssuerSigner = config.IssuerSigner
		c.DIDSigner = config.DIDSigner
		c.CapID = config.CapID
		c.Epoch = config.Epoch
		c.Nonce = config.Nonce
		c.SyncEpoch = config.SyncEpoch
		c.SyncNonce = config.SyncNonce
		c.ExtraVMs = slices.Clone(config.ExtraVMs)
		c.EnableP256VM = config.EnableP256VM
		c.EnableSecp256k1JsonWebKeyVM = config.EnableSecp256k1JsonWebKeyVM
	}
}
