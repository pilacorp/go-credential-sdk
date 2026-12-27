// Package didv2 provides a Go SDK for generating Decentralized Identifiers (DIDs) with
// capability-based authorization on blockchain networks.
//
// The SDK follows an Issuer-centric DID model where DIDs are not considered valid
// without an Issuer Signature. The issuance process involves:
//   - Generating or using existing key pairs
//   - Creating DID Documents with metadata
//   - Generating Issuer Signatures for authorization
//   - Building blockchain-ready transactions
//
// The SDK supports two deployment models:
//   - Model 1: Single-service where one backend holds both Issuer and DID keys
//   - Model 2: Split model where Issuer and DID owner are in separate environments
//
// The SDK does not submit transactions to the blockchain. It only creates raw
// transactions that must be submitted separately.
//
// For complete documentation and examples, see:
// https://github.com/pilacorp/go-credential-sdk/tree/main/didv2
package didv2

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/pilacorp/go-credential-sdk/didv2/did"
	"github.com/pilacorp/go-credential-sdk/didv2/didcontract"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/signeraddr"
	"github.com/pilacorp/go-credential-sdk/didv2/internal/vmid"
	"github.com/pilacorp/go-credential-sdk/didv2/issuer"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

// DIDGenerator orchestrates the DID generation and transaction creation workflow.
//
// It serves as a facade/orchestrator that coordinates the following steps:
//   - Key pair generation (if needed)
//   - Issuer signature creation
//   - DID Document generation
//   - Transaction data preparation
type DIDGenerator struct {
	baseConfig  *DIDConfig
	didContract *didcontract.Contract
}

// NewDIDGenerator creates a new DIDGenerator instance with the provided configuration options.
//
// It initializes the DID contract client and applies the given options to configure
// the generator. If no options are provided, default values are used.
//
// Example:
//
//	generator, err := didv2.NewDIDGenerator(
//	    didv2.WithRPC("https://rpc-new.pila.vn"),
//	    didv2.WithIssuerSignerProvider(issuerSigner),
//	)
func NewDIDGenerator(options ...DIDOption) (*DIDGenerator, error) {
	cfg := DIDConfig{
		RPC:        DefaultRPC,
		ChainID:    DefaultChainID,
		DIDSMCAddr: DefaultDIDSMCAddress,
		Method:     DefaultMethod,
	}

	if err := applyOptions(&cfg, options); err != nil {
		return nil, err
	}

	didContract, err := didcontract.NewContract(contractConfig(cfg.RPC, &cfg))
	if err != nil {
		return nil, fmt.Errorf("failed to initialize did contract: %w", err)
	}

	return &DIDGenerator{
		baseConfig:  &cfg,
		didContract: didContract,
	}, nil
}

// GenerateDID generates a new key pair and creates a complete DID issuance workflow.
//
// This is a high-level API that automatically:
//   - Generates a new ECDSA key pair
//   - Generates and checks a DID Document
//   - Creates an issuer signature
//   - Builds and signs a transaction
//
// The generated private key is included in the result's Secret field.
//
// The document holds #key-1, the DID key, then the methods of
// WithVerificationMethods under their own ids, then the P-256 key, then the
// JsonWebKey, each when asked for. Each of the last two takes the lowest #key-N
// still free.
//
// The ctx parameter is used for blockchain queries (e.g., syncing epoch/nonce).
// The didType parameter specifies the type of DID (People, Item, Location, Activity).
// The hash parameter is an optional hash value to include in the DID Document metadata.
// The metadata parameter contains additional key-value pairs for the DID Document.
//
// Returns a DIDTxResult containing the DID identifier, document, transaction, and secret.
func (d *DIDGenerator) GenerateDID(
	ctx context.Context,
	didType did.DIDType,
	hash string,
	metadata map[string]any,
	options ...DIDOption,
) (*DIDTxResult, error) {
	cfg, err := d.resolveConfig(options...)
	if err != nil {
		return nil, err
	}

	// 1. Generate key pair: one scalar, published as secp256k1 and P-256.
	keyPair, err := did.GenerateDualCurveKeyPair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate key pair: %w", err)
	}

	// init did signer from private key of did.
	didSigner, err := signer.NewDefaultProvider(keyPair.GetPrivateKeyHex())
	if err != nil {
		return nil, fmt.Errorf("failed to create did signer: %w", err)
	}

	cfg.DIDSigner = didSigner

	// 2. Publish the P-256 key only when asked; the scalar is the same either way,
	// so the method can be added later from the returned private key.
	if cfg.EnableP256VM {
		didAddr, err := did.AddressFromPublicKeyHex(keyPair.GetPublicKeyHex())
		if err != nil {
			return nil, fmt.Errorf("failed to convert public key hex to address: %w", err)
		}

		didIdentifier := did.ToDID(cfg.Method, didAddr)
		p256VM, err := did.NewP256MultikeyVM(didIdentifier, nextKeyID(didIdentifier, cfg.ExtraVMs), keyPair.P256PublicKey)
		if err != nil {
			return nil, fmt.Errorf("failed to build P-256 verification method: %w", err)
		}

		cfg.ExtraVMs = append(cfg.ExtraVMs, did.NewSpec(p256VM))
	}

	// 3. Generate DID TX.
	didTx, err := d.generateDIDTX(ctx, cfg, didType, keyPair.GetPublicKeyHex(), hash, metadata)
	if err != nil {
		return nil, fmt.Errorf("failed to generate DID TX: %w", err)
	}

	// 4. add secret to did tx result.
	didTx.Secret = &Secret{PrivateKeyHex: keyPair.GetPrivateKeyHex()}

	return didTx, nil
}

// GenerateDIDTX creates a transaction to register a DID from an existing public key.
//
// This is a lower-level API that requires the DID public key to be provided.
// It performs the same workflow as GenerateDID but uses an existing key pair
// instead of generating a new one.
//
// This method is useful when:
//   - The key pair is generated separately
//   - You need to regenerate a transaction without creating a new key pair
//
// WithSecp256k1JWK adds its method here too, after the extra methods and with the
// lowest #key-N free beside them. WithP256Multikey has no effect, since there is no
// P-256 key here: to rebuild a document GenerateDID made with it, pass the published
// P-256 method with WithVerificationMethods, after the other extra methods. Without
// it the JsonWebKey takes its number, and the document is another one.
//
// The ctx parameter is used for blockchain queries (e.g., syncing epoch/nonce).
// The didPublicKeyHex parameter must be a valid hex-encoded public key (compressed or uncompressed).
// The hash parameter is an optional hash value to include in the DID Document metadata.
// The metadata parameter contains additional key-value pairs for the DID Document.
//
// Requires an IssuerSigner and a DIDSigner (via options or base config); the
// DIDSigner must be the signer of didPublicKeyHex.
// Returns a DIDTxResult containing the DID identifier, document, and transaction.
func (d *DIDGenerator) GenerateDIDTX(
	ctx context.Context,
	didType did.DIDType,
	didPublicKeyHex, hash string,
	metadata map[string]any,
	options ...DIDOption,
) (*DIDTxResult, error) {
	cfg, err := d.resolveConfig(options...)
	if err != nil {
		return nil, err
	}

	return d.generateDIDTX(ctx, cfg, didType, didPublicKeyHex, hash, metadata)
}

// nextKeyID is the id of the method the generator adds after #key-1 and extraVMs.
func nextKeyID(didIdentifier string, extraVMs []did.VerificationMethodSpec) string {
	ids := []string{"#key-1"}
	for _, spec := range extraVMs {
		ids = append(ids, spec.VM.Id)
	}

	return vmid.FirstFreeKey(didIdentifier, ids)
}

// generateDIDTX is GenerateDIDTX for a resolved cfg, which it may change.
func (d *DIDGenerator) generateDIDTX(
	ctx context.Context,
	cfg *DIDConfig,
	didType did.DIDType,
	didPublicKeyHex, hash string,
	metadata map[string]any,
) (*DIDTxResult, error) {
	// 1. Check the signers.
	if cfg.IssuerSigner == nil {
		return nil, fmt.Errorf("issuer signer is required")
	}

	issuerAccount, err := signeraddr.Of("issuer signer", cfg.IssuerSigner)
	if err != nil {
		return nil, err
	}
	issuerAddr := issuerAccount.Hex()

	didAddr, err := did.AddressFromPublicKeyHex(didPublicKeyHex)
	if err != nil {
		return nil, fmt.Errorf("failed to convert public key hex to address: %w", err)
	}
	if err := requireDIDSigner(cfg, didAddr); err != nil {
		return nil, err
	}

	// 2. Generate DID Document, before anyone signs for it.
	issuerDID := did.ToDID(cfg.Method, issuerAddr)
	didIdentifier := did.ToDID(cfg.Method, didAddr)

	// The secp256k1 key a second time, as the JsonWebKey a VC JOSE verifier needs,
	// only when asked. #key-1 keeps it as hex.
	if cfg.EnableSecp256k1JWK {
		jwkVM, err := did.NewSecp256k1JsonWebKeyVM(didIdentifier, nextKeyID(didIdentifier, cfg.ExtraVMs), didPublicKeyHex)
		if err != nil {
			return nil, fmt.Errorf("failed to build JsonWebKey verification method: %w", err)
		}

		cfg.ExtraVMs = append(cfg.ExtraVMs, did.NewSpec(jwkVM))
	}

	didDoc := did.GenerateDIDDocument(didPublicKeyHex, didIdentifier, hash, issuerDID, didType, metadata, cfg.ExtraVMs...)
	if err := didDoc.Validate(); err != nil {
		return nil, fmt.Errorf("invalid DID document: %w", err)
	}

	docHash, err := didDoc.Hash()
	if err != nil {
		return nil, fmt.Errorf("failed to hash DID document: %w", err)
	}

	// 3. Create Issuer Signature. It and the transaction carry one CapID.
	if err := ensureCapID(cfg); err != nil {
		return nil, err
	}

	payload, err := issueDIDPayload(cfg, didType, didAddr, issuerAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to generate issuer signature: %w", err)
	}

	// One client serves both the signature and the transaction.
	contract, release, err := d.resolveContract(ctx, cfg, cfg.SyncEpoch || cfg.SyncNonce)
	if err != nil {
		return nil, err
	}
	defer release()

	issuerSig, err := signIssueDID(ctx, contract, cfg, payload)
	if err != nil {
		return nil, fmt.Errorf("failed to generate issuer signature: %w", err)
	}

	// 4. Create DID Tx Transaction.
	nonce, err := senderNonce(ctx, contract, cfg, common.HexToAddress(didAddr))
	if err != nil {
		return nil, fmt.Errorf("failed to generate create DID transaction: %w", err)
	}

	txResult, err := contract.CreateDIDTx(ctx, &didcontract.CreateDIDRequest{
		IssuerAddress: issuerAddr,
		IssuerSig:     issuerSig,
		DocHash:       docHash,
		DIDType:       didType,
		CapID:         cfg.CapID,
		Nonce:         nonce,
	}, cfg.DIDSigner)
	if err != nil {
		return nil, fmt.Errorf("failed to generate create DID transaction: failed to generate DID TX from issuer signature: %w", err)
	}

	// 5. To did result.
	return &DIDTxResult{
		DID:         didIdentifier,
		Document:    didDoc,
		Transaction: txResult,
	}, nil
}

// GenerateIssuerSignature generates an issuer signature for authorizing DID issuance.
//
// The issuer signature proves that the Issuer authorizes the creation of a specific DID.
// It is created by signing a capability payload (EIP-191 format) that includes:
//   - Contract address
//   - Issuer address
//   - DID address
//   - DID type
//   - Capability epoch
//   - Capability ID
//
// If SyncEpoch is enabled, the epoch is automatically fetched from the blockchain.
//
// A CapID is required, from WithCapID or the generator's config: make one with
// issuer.GenerateCapID and pass the same one to GenerateDIDCreateTransaction.
//
// The ctx parameter is used for blockchain queries when syncing epoch.
// The didType parameter specifies the type of DID being issued.
// The didAddr parameter is the Ethereum address derived from the DID public key.
// The issuerAddr parameter is the Ethereum address of the Issuer, which must be
// the address of the IssuerSigner.
//
// Requires an IssuerSigner to be configured (via options or base config).
// Returns an issuer Signature containing R, S, V components.
func (d *DIDGenerator) GenerateIssuerSignature(
	ctx context.Context,
	didType did.DIDType,
	didAddr, issuerAddr string,
	options ...DIDOption,
) (*issuer.Signature, error) {
	cfg, err := d.resolveConfig(options...)
	if err != nil {
		return nil, err
	}
	if cfg.IssuerSigner == nil {
		return nil, fmt.Errorf("issuer signer is required")
	}
	if err := requireCapID(cfg); err != nil {
		return nil, err
	}

	payload, err := issueDIDPayload(cfg, didType, didAddr, issuerAddr)
	if err != nil {
		return nil, err
	}

	contract, release, err := d.resolveContract(ctx, cfg, cfg.SyncEpoch)
	if err != nil {
		return nil, err
	}
	defer release()

	return signIssueDID(ctx, contract, cfg, payload)
}

// issueDIDPayload is what the issuer of cfg signs to let didAddr be created. It
// checks all of it, so a bad value is reported before anything is dialled.
func issueDIDPayload(cfg *DIDConfig, didType did.DIDType, didAddr, issuerAddr string) (*issuer.IssueDIDPayload, error) {
	payload := &issuer.IssueDIDPayload{
		ContractAddress: cfg.DIDSMCAddr,
		IssuerAddress:   issuerAddr,
		DidAddress:      didAddr,
		DidType:         didType,
		Epoch:           cfg.Epoch,
		CapID:           cfg.CapID,
	}
	if err := payload.Validate(); err != nil {
		return nil, fmt.Errorf("failed to create issuer signature: %w", err)
	}
	if err := signeraddr.Require("issuer signer", cfg.IssuerSigner, issuerAddr); err != nil {
		return nil, fmt.Errorf("failed to create issuer signature: %w", err)
	}

	return payload, nil
}

// signIssueDID signs a payload of issueDIDPayload, over the contract's epoch
// when cfg.SyncEpoch is set.
func signIssueDID(ctx context.Context, contract *didcontract.Contract, cfg *DIDConfig, payload *issuer.IssueDIDPayload) (*issuer.Signature, error) {
	epoch, err := capabilityEpoch(ctx, contract, cfg, payload.IssuerAddress)
	if err != nil {
		return nil, err
	}
	payload.Epoch = epoch

	issuerSig, err := issuer.GenerateIssueDIDSignature(payload, cfg.IssuerSigner)
	if err != nil {
		return nil, fmt.Errorf("failed to create issuer signature: %w", err)
	}

	return issuerSig, nil
}

// GenerateDIDCreateTransaction generates a signed raw transaction for creating a DID on-chain.
//
// This method builds the transaction data and signs it using the DID signer to create
// a raw transaction ready for blockchain submission.
//
// If SyncNonce is enabled, the nonce is automatically fetched from the blockchain.
// Otherwise, the nonce from the configuration (default 0) is used.
//
// The ctx parameter is used for blockchain queries when syncing nonce.
// The didType parameter specifies the type of DID.
// The docHash parameter is the hash of the DID Document (from DIDDocument.Hash()).
// The didAddr parameter is the Ethereum address of the DID, which must be the
// address of the DIDSigner: the contract registers the sender.
// The issuerAddr parameter is the Ethereum address of the Issuer.
// The issuerSig parameter is the issuer signature authorizing the DID creation.
//
// A CapID is required, from WithCapID or the generator's config: the one issuerSig
// was signed over.
//
// Requires a DIDSigner to be configured (via options or base config).
// Returns a Transaction containing the raw transaction hex and transaction hash.
func (d *DIDGenerator) GenerateDIDCreateTransaction(
	ctx context.Context,
	didType did.DIDType,
	docHash, didAddr, issuerAddr string,
	issuerSig *issuer.Signature,
	options ...DIDOption,
) (*didcontract.Transaction, error) {
	cfg, err := d.resolveConfig(options...)
	if err != nil {
		return nil, err
	}
	if err := requireDIDSigner(cfg, didAddr); err != nil {
		return nil, err
	}
	if err := requireCapID(cfg); err != nil {
		return nil, err
	}

	req := &didcontract.CreateDIDRequest{
		IssuerAddress: issuerAddr,
		IssuerSig:     issuerSig,
		DocHash:       docHash,
		DIDType:       didType,
		CapID:         cfg.CapID,
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("failed to generate DID TX from issuer signature: invalid request: %w", err)
	}

	contract, nonce, release, err := d.senderContract(ctx, cfg, "did signer", cfg.DIDSigner)
	if err != nil {
		return nil, err
	}
	defer release()
	req.Nonce = nonce

	txResult, err := contract.CreateDIDTx(ctx, req, cfg.DIDSigner)
	if err != nil {
		return nil, fmt.Errorf("failed to generate DID TX from issuer signature: %w", err)
	}

	return txResult, nil
}

// GenerateSetDocumentHashTransaction generates a signed raw transaction for
// updating an existing DID's document hash on-chain using the capability flow:
//
//	setDocumentHash(signer, docHash, capId, v, r, s)
//
// The tx is signed by the DID (cfg.DIDSigner). issuerSig is the Signature of a
// GenerateUpdateCapability for that DID, and its CapID is given here with
// WithCapID or the generator's config. A GenerateIssuerSignature output is a
// CAP_CREATE: the contract refuses it for an update.
//
// didAddr becomes the contract's signer argument; the DID is the transaction's
// sender. The contract reverts unless didAddr is the address that signed
// issuerSig, as when an issuer updates its own DID.
//
// Deprecated: did-registrar refuses setDocumentHash for a document update,
// because it carries no attribute to rebuild the document from. Use
// GenerateSetAttributeByIssuerTransaction, or, for an update the DID signs
// itself, GenerateUpdateCapability and GenerateSetAttributeTransaction.
func (d *DIDGenerator) GenerateSetDocumentHashTransaction(
	ctx context.Context,
	docHash, didAddr string,
	issuerSig *issuer.Signature,
	options ...DIDOption,
) (*didcontract.Transaction, error) {
	cfg, err := d.resolveConfig(options...)
	if err != nil {
		return nil, err
	}

	if cfg.DIDSigner == nil {
		return nil, fmt.Errorf("did signer is required")
	}
	if issuerSig == nil {
		return nil, fmt.Errorf("issuer signature is required")
	}
	if err := requireCapID(cfg); err != nil {
		return nil, err
	}

	req := &didcontract.SetDocumentHashRequest{
		DIDAddress: didAddr,
		DocHash:    docHash,
		CapID:      cfg.CapID,
		IssuerSig:  issuerSig,
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("failed to generate setDocumentHash Tx: invalid request: %w", err)
	}

	contract, nonce, release, err := d.senderContract(ctx, cfg, "did signer", cfg.DIDSigner)
	if err != nil {
		return nil, err
	}
	defer release()
	req.Nonce = nonce

	txResult, err := contract.SetDocumentHashTx(ctx, req, cfg.DIDSigner)
	if err != nil {
		return nil, fmt.Errorf("failed to generate setDocumentHash Tx: %w", err)
	}
	return txResult, nil
}

// GenerateSetDocumentHashByIssuerTransaction generates a signed raw transaction
// for updating an existing DID's document hash on-chain by the issuer:
//
//	setDocumentHashByIssuer(did, docHash)
//
// The tx is signed by the issuer (cfg.IssuerSigner).
//
// Deprecated: did-registrar refuses setDocumentHashByIssuer for a document
// update, because it carries no attribute to rebuild the document from. Use
// GenerateSetAttributeByIssuerTransaction.
func (d *DIDGenerator) GenerateSetDocumentHashByIssuerTransaction(
	ctx context.Context,
	docHash, didAddr string,
	options ...DIDOption,
) (*didcontract.Transaction, error) {
	cfg, err := d.resolveConfig(options...)
	if err != nil {
		return nil, err
	}

	if cfg.IssuerSigner == nil {
		return nil, fmt.Errorf("issuer signer is required")
	}

	req := &didcontract.SetDocumentHashByIssuerRequest{
		DIDAddress: didAddr,
		DocHash:    docHash,
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("failed to generate setDocumentHashByIssuer Tx: invalid request: %w", err)
	}

	contract, nonce, release, err := d.senderContract(ctx, cfg, "issuer signer", cfg.IssuerSigner)
	if err != nil {
		return nil, err
	}
	defer release()
	req.Nonce = nonce

	txResult, err := contract.SetDocumentHashByIssuerTx(ctx, req, cfg.IssuerSigner)
	if err != nil {
		return nil, fmt.Errorf("failed to generate setDocumentHashByIssuer Tx: %w", err)
	}
	return txResult, nil
}

// GenerateUpdateCapability signs the CAP_UPDATE that lets didAddr send its own
// document updates (GenerateSetAttributeTransaction). It is signed by
// cfg.IssuerSigner, the DID's issuer, or the DID itself when an issuer updates
// its own DID.
//
// The epoch is cfg.Epoch, or the contract's when SyncEpoch is set. The CapID is
// cfg.CapID, generated when empty. The capability carries the CapID, the
// registry (cfg.DIDSMCAddr) and the epoch it was signed over.
//
// The contract does not bind a capability to a document or a nonce: it stays
// valid for every later update of didAddr until the issuer revokes CapID or
// bumps its epoch.
//
// Revoking a verification method does not stop a leaked DID key from sending
// updates under a capability it already has. The issuer must revoke each of
// those capIds, or call bumpCapabilityEpoch, which ends every capability that
// issuer has signed for that registry, used or not, including a CAP_CREATE
// signature not yet sent.
func (d *DIDGenerator) GenerateUpdateCapability(
	ctx context.Context,
	didAddr string,
	options ...DIDOption,
) (*UpdateCapability, error) {
	capability, err := d.updateCapability(ctx, didAddr, options...)
	if err != nil {
		return nil, fmt.Errorf("update capability: %w", err)
	}

	return capability, nil
}

func (d *DIDGenerator) updateCapability(
	ctx context.Context,
	didAddr string,
	options ...DIDOption,
) (*UpdateCapability, error) {
	cfg, err := d.resolveConfig(options...)
	if err != nil {
		return nil, err
	}

	if cfg.IssuerSigner == nil {
		return nil, fmt.Errorf("issuer signer is required")
	}

	if _, err := signeraddr.Of("issuer signer", cfg.IssuerSigner); err != nil {
		return nil, err
	}

	if err := ensureCapID(cfg); err != nil {
		return nil, err
	}

	issuerAddr := cfg.IssuerSigner.GetAddress()

	payload := &issuer.UpdateCapabilityPayload{
		ContractAddress: cfg.DIDSMCAddr,
		IssuerAddress:   issuerAddr,
		DidAddress:      didAddr,
		CapID:           cfg.CapID,
		Epoch:           cfg.Epoch,
	}
	if err := payload.Validate(); err != nil {
		return nil, err
	}

	contract, release, err := d.resolveContract(ctx, cfg, cfg.SyncEpoch)
	if err != nil {
		return nil, err
	}
	defer release()

	payload.Epoch, err = capabilityEpoch(ctx, contract, cfg, issuerAddr)
	if err != nil {
		return nil, err
	}

	sig, err := issuer.GenerateUpdateCapabilitySignature(payload, cfg.IssuerSigner)
	if err != nil {
		return nil, err
	}

	return &UpdateCapability{
		IssuerAddress: issuerAddr, DIDAddress: didAddr, CapID: cfg.CapID,
		Registry: cfg.DIDSMCAddr, Epoch: payload.Epoch, Signature: sig,
	}, nil
}

// GenerateSetAttributeTransaction signs the DID's own document update:
//
//	setAttribute(signer, name, value, docHash, capId, v, r, s)
//
// The tx is signed by cfg.DIDSigner, which must be the DID the capability was
// signed for, and goes to cfg.DIDSMCAddr, which must be the capability's
// Registry. name and value are the attribute an attribute.Update carries;
// docHash is its DocHash.
//
// The nonce is cfg.Nonce, or the node's pending nonce when SyncNonce is set. A
// registrar that reserves nonces may expect a higher one: take it from the
// registrar when it reports one.
func (d *DIDGenerator) GenerateSetAttributeTransaction(
	ctx context.Context,
	docHash, name string,
	value []byte,
	capability *UpdateCapability,
	options ...DIDOption,
) (*didcontract.Transaction, error) {
	tx, err := d.setAttributeTx(ctx, docHash, name, value, capability, options...)
	if err != nil {
		return nil, fmt.Errorf("setAttribute Tx: %w", err)
	}

	return tx, nil
}

func (d *DIDGenerator) setAttributeTx(
	ctx context.Context,
	docHash, name string,
	value []byte,
	capability *UpdateCapability,
	options ...DIDOption,
) (*didcontract.Transaction, error) {
	cfg, err := d.resolveConfig(options...)
	if err != nil {
		return nil, err
	}

	if cfg.DIDSigner == nil {
		return nil, fmt.Errorf("did signer is required")
	}

	if capability == nil || capability.Signature == nil {
		return nil, fmt.Errorf("update capability is required")
	}

	didAccount, err := signeraddr.Of("did signer", cfg.DIDSigner)
	if err != nil {
		return nil, err
	}

	// The contract reads the DID from the tx sender, so a capability for
	// another DID reverts on chain; refuse it here instead.
	if !common.IsHexAddress(capability.DIDAddress) || common.HexToAddress(capability.DIDAddress) != didAccount {
		return nil, fmt.Errorf("update capability is for %s, the did signer is %s",
			errtext.Quote(capability.DIDAddress), errtext.Quote(cfg.DIDSigner.GetAddress()))
	}

	// The signature covers the registry: sent to another, the contract
	// recovers another signer and reverts.
	if !common.IsHexAddress(capability.Registry) ||
		common.HexToAddress(capability.Registry) != common.HexToAddress(cfg.DIDSMCAddr) {
		return nil, fmt.Errorf("update capability is signed for registry %s, the transaction goes to %s",
			errtext.Quote(capability.Registry), errtext.Quote(cfg.DIDSMCAddr))
	}

	req := &didcontract.SetAttributeRequest{
		IssuerAddress: capability.IssuerAddress,
		Name:          name,
		Value:         value,
		DocHash:       docHash,
		CapID:         capability.CapID,
		CapabilitySig: capability.Signature,
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	contract, nonce, release, err := d.senderContract(ctx, cfg, "did signer", cfg.DIDSigner)
	if err != nil {
		return nil, err
	}
	defer release()
	req.Nonce = nonce

	tx, err := contract.SetAttributeTx(ctx, req, cfg.DIDSigner)
	if err != nil {
		return nil, err
	}

	return tx, nil
}

// GenerateSetAttributeByIssuerTransaction signs the issuer's update of a DID it
// issued:
//
//	setAttributeByIssuer(did, name, value, docHash)
//
// The tx is signed by cfg.IssuerSigner. The nonce is cfg.Nonce, or the node's
// pending nonce when SyncNonce is set.
func (d *DIDGenerator) GenerateSetAttributeByIssuerTransaction(
	ctx context.Context,
	docHash, didAddr, name string,
	value []byte,
	options ...DIDOption,
) (*didcontract.Transaction, error) {
	tx, err := d.setAttributeByIssuerTx(ctx, docHash, didAddr, name, value, options...)
	if err != nil {
		return nil, fmt.Errorf("setAttributeByIssuer Tx: %w", err)
	}

	return tx, nil
}

func (d *DIDGenerator) setAttributeByIssuerTx(
	ctx context.Context,
	docHash, didAddr, name string,
	value []byte,
	options ...DIDOption,
) (*didcontract.Transaction, error) {
	cfg, err := d.resolveConfig(options...)
	if err != nil {
		return nil, err
	}

	if cfg.IssuerSigner == nil {
		return nil, fmt.Errorf("issuer signer is required")
	}

	req := &didcontract.SetAttributeByIssuerRequest{
		DIDAddress: didAddr,
		Name:       name,
		Value:      value,
		DocHash:    docHash,
	}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("invalid request: %w", err)
	}

	contract, nonce, release, err := d.senderContract(ctx, cfg, "issuer signer", cfg.IssuerSigner)
	if err != nil {
		return nil, err
	}
	defer release()
	req.Nonce = nonce

	tx, err := contract.SetAttributeByIssuerTx(ctx, req, cfg.IssuerSigner)
	if err != nil {
		return nil, err
	}

	return tx, nil
}

// resolveConfig applies the options of one call to a copy of the base config.
// The copy has its own ExtraVMs, so a call may append to it. CapID stays empty
// when nobody set it: see ensureCapID and requireCapID.
func (d *DIDGenerator) resolveConfig(options ...DIDOption) (*DIDConfig, error) {
	if d == nil || d.baseConfig == nil {
		return nil, errors.New("didv2: the DID generator is not initialized: make it with NewDIDGenerator")
	}

	cfg := *d.baseConfig
	cfg.ExtraVMs = slices.Clone(d.baseConfig.ExtraVMs)

	if err := applyOptions(&cfg, options); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// applyOptions applies options to cfg and refuses a nil one.
func applyOptions(cfg *DIDConfig, options []DIDOption) error {
	for _, opt := range options {
		if opt == nil {
			return errors.New("didv2: a nil DIDOption was passed: pass an option, or leave it out")
		}
		opt(cfg)
	}

	return nil
}

// ensureCapID makes a CapID when none is set. It is for a call that both signs
// the capability and uses or returns its id.
func ensureCapID(cfg *DIDConfig) error {
	if cfg.CapID != "" {
		return nil
	}

	capID, err := issuer.GenerateCapID()
	if err != nil {
		return fmt.Errorf("failed to generate cap ID: %w", err)
	}

	cfg.CapID = capID

	return nil
}

// requireCapID is for a call that makes only one half, the signature or the
// transaction: an id made here would be in that half alone, and the contract
// would recover another issuer.
func requireCapID(cfg *DIDConfig) error {
	if cfg.CapID == "" {
		return errors.New("cap ID is required: make one with issuer.GenerateCapID and pass it with WithCapID to the call that signs the capability and to the call that builds the transaction")
	}

	return nil
}

// requireDIDSigner refuses a DID signer that is not didAddr. The contract takes
// the DID from the transaction's sender, so another signer's transaction would
// revert with its nonce spent.
func requireDIDSigner(cfg *DIDConfig, didAddr string) error {
	if cfg.DIDSigner == nil {
		return errors.New("did signer is required")
	}
	if !common.IsHexAddress(didAddr) {
		return fmt.Errorf("invalid did address: %s", errtext.Quote(didAddr))
	}

	return signeraddr.Require("did signer", cfg.DIDSigner, didAddr)
}

// senderContract returns the contract client for a transaction sender signs, the
// transaction's nonce, and a release function the caller must defer. role names
// the sender in an error. Its address is read only with SyncNonce, before
// anything is dialled.
func (d *DIDGenerator) senderContract(
	ctx context.Context,
	cfg *DIDConfig,
	role string,
	sender signer.SignerProvider,
) (*didcontract.Contract, uint64, func(), error) {
	var account common.Address

	if cfg.SyncNonce {
		var err error
		if account, err = signeraddr.Of(role, sender); err != nil {
			return nil, 0, nil, fmt.Errorf("failed to get nonce: %w", err)
		}
	}

	contract, release, err := d.resolveContract(ctx, cfg, cfg.SyncNonce)
	if err != nil {
		return nil, 0, nil, err
	}

	nonce, err := senderNonce(ctx, contract, cfg, account)
	if err != nil {
		release()

		return nil, 0, nil, err
	}

	return contract, nonce, release, nil
}

// senderNonce is the nonce of a transaction account sends: cfg.Nonce, or with
// SyncNonce the account's pending nonce.
func senderNonce(ctx context.Context, contract *didcontract.Contract, cfg *DIDConfig, account common.Address) (uint64, error) {
	if !cfg.SyncNonce {
		return cfg.Nonce, nil
	}

	return contract.GetNonce(ctx, account)
}

// capabilityEpoch is the epoch issuerAddr signs a capability over: cfg.Epoch, or
// with SyncEpoch the contract's.
func capabilityEpoch(ctx context.Context, contract *didcontract.Contract, cfg *DIDConfig, issuerAddr string) (uint64, error) {
	if !cfg.SyncEpoch {
		return cfg.Epoch, nil
	}

	epoch, err := contract.GetCapabilityEpoch(ctx, issuerAddr)
	if err != nil {
		return 0, fmt.Errorf("failed to get capability epoch: %w", err)
	}

	return epoch, nil
}

// resolveContract returns the contract client for one call and a release
// function the caller must defer. needRPC says whether the call reads the chain.
// The shared d.didContract serves a call whose RPC, contract and chain all match
// the base config; release is then a no-op. Any other call gets its own client,
// closed by release, and a call that reads nothing gets it without an RPC URL, so
// nothing is dialled for it. The deadline of ctx, else 30 seconds, bounds the dial
// of a per-call ws or ipc client; an http URL does no I/O at dial time. A call checks its
// arguments before it comes here.
func (d *DIDGenerator) resolveContract(ctx context.Context, cfg *DIDConfig, needRPC bool) (*didcontract.Contract, func(), error) {
	noop := func() {}

	if strings.EqualFold(cfg.DIDSMCAddr, d.baseConfig.DIDSMCAddr) &&
		cfg.ChainID == d.baseConfig.ChainID &&
		cfg.RPC == d.baseConfig.RPC {
		return d.didContract, noop, nil
	}

	rpcURL := cfg.RPC
	if !needRPC {
		rpcURL = ""
	}
	c, err := didcontract.NewContractContext(ctx, contractConfig(rpcURL, cfg))
	if err != nil {
		return nil, noop, fmt.Errorf("failed to initialize per-call contract client: %w", err)
	}
	return c, c.Close, nil
}

// contractConfig maps a generator config to a contract client config, so the
// shared client and the per-call clients are built from the same fields.
func contractConfig(rpcURL string, cfg *DIDConfig) *didcontract.Config {
	return &didcontract.Config{
		RPCURL:          rpcURL,
		ContractAddress: cfg.DIDSMCAddr,
		ChainID:         cfg.ChainID,
	}
}
