# NDA DID SDK V2 (`didv2`)

**Official Go SDK for generating Decentralized Identifiers (DIDs) with capability-based authorization.**

This SDK allows you to:

- Generate **NDA-compliant DIDs** locally with capability-based authorization
- Create **DID Documents** with customizable metadata
- Use signer providers for flexible authentication
- Generate **pre-signed transactions** for anchoring DIDs on the NDA Chain (SDK does not submit transactions)

- **Generate transactions** for existing key pairs or create new DIDs with auto-generated keys

---

## Key Features

- **Capability-based DID Generation**: Create DIDs with capability-based authorization for enhanced security
- **Signer Provider Support**: Flexible signer interface for different authentication mechanisms
- **Flexible Key Management**: Create new DIDs with auto-generated keys or use existing key pairs
- **Customizable DID Documents**: Attach structured metadata (name, type, etc.) to your DID
- **Pre-signed Transactions**: Generate blockchain-ready transactions for NDA Chain anchoring
- **Transaction Regeneration**: Re-create failed transactions without regenerating keys or DID
- **Epoch & Nonce Synchronization**: Automatic synchronization of capability epochs and transaction nonces
- **Sub-DID**: create a Sub-DID under a root DID with one call (`didv2/subdid`, see [Sub-DID](#sub-did))

---

## Installation

Add the SDK to your Go project:

```bash
go get github.com/pilacorp/go-credential-sdk/didv2

```

---

## Getting Started

The DID SDK V2 uses a capability-based signing model where a signer provider must sign a capability payload to authorize DID creation. This provides better security and control over DID issuance.

### Quick Start

Minimal flow: create generator with issuer signer, then generate DID. Use the returned `TxHex` to submit to the blockchain.

```go
import (
    "context"
    "fmt"
    "github.com/pilacorp/go-credential-sdk/didv2"
    "github.com/pilacorp/go-credential-sdk/didv2/did"
    "github.com/pilacorp/go-credential-sdk/didv2/signer"
)

ctx := context.Background()
issuerSigner, _ := signer.NewDefaultProvider("0x...") // Issuer private key

generator, _ := didv2.NewDIDGenerator(
    didv2.WithIssuerSignerProvider(issuerSigner),
)

res, _ := generator.GenerateDID(ctx, did.DIDTypePeople, "", nil)

fmt.Println(res.DID)                    // e.g. did:nda:0x...
fmt.Println(res.Transaction.TxHex)      // Submit this to the chain
```

### Initialization

```go
import (
    "context"
    "log"

    "github.com/pilacorp/go-credential-sdk/didv2"
)

ctx := context.Background()

// Initialize DID Generator with default values
didGenerator, err := didv2.NewDIDGenerator()
if err != nil {
    log.Fatalf("Failed to initialize DID generator: %v", err)
}

// Or with custom configuration
didGenerator, err := didv2.NewDIDGenerator(
    didv2.WithRPC("https://rpc-testnet-new.pila.vn"),
    didv2.WithDIDChainID(704),
    didv2.WithDIDAddressSMC("0x75e7b09a24bCE5a921bABE27b62ec7bfE2230d6A"),
    didv2.WithMethod("did:nda"),
    // didv2.WithIssuerSignerProvider(issuerSigner), // Optional: Set a global issuer signer here
)
if err != nil {
    log.Fatalf("Failed to initialize DID generator: %v", err)
}

```

### Default Configuration

The SDK provides sensible defaults:

- **RPC**: `https://rpc-new.pila.vn`
- **ChainID**: `704`
- **DID Contract Address**: `0x75e7b09a24bce5a921babe27b62ec7bfe2230d6a`
- **Method**: `did:nda`

---

## Creating DID Transactions

The SDK uses a **Generator** pattern. You can configure a **Global Issuer** (Signer Provider) when initializing the generator, or provide a **Custom Issuer** for specific transactions.

### Pattern 1: Global Issuer (Recommended)

_Use this when one account (e.g., an Admin or Organization) issues all DIDs. You inject the signer once during initialization._

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/pilacorp/go-credential-sdk/didv2"
    "github.com/pilacorp/go-credential-sdk/didv2/did"
    "github.com/pilacorp/go-credential-sdk/didv2/signer"
)

func main() {
    ctx := context.Background()

    // 1. Create the Global Issuer (Signer Provider)
    issuerPrivateKey := "0x..."
    signerProvider, err := signer.NewDefaultProvider(issuerPrivateKey)
    if err != nil {
        log.Fatalf("Failed to create signer provider: %v", err)
    }

    // 2. Initialize Generator with the Global Signer
    didGenerator, err := didv2.NewDIDGenerator(
        didv2.WithRPC("https://rpc-testnet-new.pila.vn"),
        didv2.WithDIDChainID(704),
        didv2.WithDIDAddressSMC("0x75e7b09a24bCE5a921bABE27b62ec7bfE2230d6A"),
        didv2.WithMethod("did:nda"),
        didv2.WithIssuerSignerProvider(signerProvider), // <--- Injected Globally
    )
    if err != nil {
        log.Fatalf("Failed to initialize DID generator: %v", err)
    }

    // 3. Generate DID (Issuer Signer is automatically used)
    generatedDID, err := didGenerator.GenerateDID(
        ctx,
        did.DIDTypePeople,
        "",
        map[string]interface{}{
            "name": "User 1",
            "type": "people",
        },
        // No need to pass issuer signer here (already set globally)
    )
    if err != nil {
        log.Fatalf("Failed to generate DID: %v", err)
    }

    fmt.Printf("Generated DID: %s\n", generatedDID.DID)
}

```

### Pattern 2: Custom / Override Issuer

_Use this when you need to switch issuers dynamically or didn't set a global one._

```go
func main() {
    ctx := context.Background()

    // 1. Initialize Generator (Without a global signer)
    didGenerator, _ := didv2.NewDIDGenerator()

    // 2. Create a Specific Issuer for this transaction
    specificIssuerKey := "0x..."
    customSigner, _ := signer.NewDefaultProvider(specificIssuerKey)

    // 3. Generate DID with Custom Issuer Signer Option
    generatedDID, err := didGenerator.GenerateDID(
        ctx,
        did.DIDTypeItem,
        "",
        map[string]interface{}{ "name": "Item A" },
        didv2.WithIssuerSignerProvider(customSigner), // <--- Injected Locally
    )
    if err != nil {
        log.Fatalf("Failed to generate DID: %v", err)
    }
}

```

### Which function to use?

| Scenario | Use |
|----------|-----|
| SDK generates key and you want a full DID + signed tx in one call | `GenerateDID` |
| You already have a key pair (public key hex) | `GenerateDIDTX` |
| Split flow: Backend issues, Wallet signs | `GenerateIssuerSignature` (Backend) + `GenerateDIDCreateTransaction` or `didcontract.CreateDIDTx` (Wallet) |

- **Single-service (one backend holds both issuer and DID keys):** use `GenerateDID` or `GenerateDIDTX`.
- **Split (Issuer in Backend, DID key in Wallet):** Backend calls `GenerateIssuerSignature` and returns the payload; Wallet builds the request and calls `didcontract.CreateDIDTx` with the DID signer.

---

## Usage Examples

The SDK supports two deployment models based on your architecture requirements:

### Model 1: Single-Service Issuance Flow

**Use Case**: One backend service holds both Issuer and DID keys.

**Characteristics**:
- Backend service acts as both Issuer and DID owner
- Backend holds Issuer private key and DID private key
- Suitable when system needs full control over DID lifecycle
- No need to separate DID ownership for end-users

**Example**: See `examples/single_service/main.go`

```go
package main

import (
    "context"
    "fmt"
    
    "github.com/pilacorp/go-credential-sdk/didv2"
    "github.com/pilacorp/go-credential-sdk/didv2/did"
    "github.com/pilacorp/go-credential-sdk/didv2/signer"
)

func main() {
    ctx := context.Background()
    
    // 1. Initialize Issuer Signer
    issuerSigner, _ := signer.NewDefaultProvider("0x...") // Issuer private key
    
    // 2. Initialize DID Generator with Issuer Signer
    didGenerator, _ := didv2.NewDIDGenerator(
        didv2.WithIssuerSignerProvider(issuerSigner),
    )
    
    // 3. Generate DID (automatically creates key pair and transaction)
    result, _ := didGenerator.GenerateDID(
        ctx,
        did.DIDTypePeople,
        "",
        map[string]any{"name": "User 1"},
    )
    
    // 4. Use result.Transaction.TxHex to submit to blockchain
    fmt.Printf("DID: %s\n", result.DID)
    fmt.Printf("Transaction: %s\n", result.Transaction.TxHex)
}
```

### Model 2: Split Issuer / DID Owner Flow

**Use Case**: Issuer and DID owner are in separate environments.

**Characteristics**:
- Backend Issuer Service: Holds Issuer private key, creates Issuer Signature
- Wallet/App: Holds DID private key, generates key pair first, then signs transaction
- Suitable when DID belongs to end-user control
- Separates trust boundary between Issuer and DID owner

**Example**: See `examples/split_service/main.go`

**Flow**:

**Step 1: Wallet/App generates key pair and sends public key to Backend**
```go
// Wallet/App: Generate Key Pair
keyPair, _ := did.GenerateECDSAKeyPair()
didPublicKeyHex := keyPair.GetPublicKeyHex()
didPrivateKeyHex := keyPair.GetPrivateKeyHex() // Store securely

// Send public key to Backend API
// POST /api/v1/did/issue
// { "publicKey": didPublicKeyHex, "didType": did.DIDTypePeople }
```

**Step 2: Backend creates Issuer Signature and DID Document**
```go
// Backend: Receive DID public key from Wallet/App
didPublicKeyHex := "0x..." // From Wallet/App request

// Initialize DID Generator
didGenerator, _ := didv2.NewDIDGenerator(
    didv2.WithIssuerSignerProvider(issuerSigner),
)

// Generate Issuer Signature
issuerSig, _ := didGenerator.GenerateIssuerSignature(
    ctx,
    did.DIDTypePeople,
    didAddr,
    issuerAddr,
)

// Generate DID Document. GenerateDIDTX validates for you; when building the
// document yourself, call Validate before hashing so a duplicate or empty VM
// id never reaches the chain.
didDoc := did.GenerateDIDDocument(didPublicKeyHex, didIdentifier, "", issuerDID, did.DIDTypePeople, metadata)
if err := didDoc.Validate(); err != nil {
    return err
}
docHash, _ := didDoc.Hash()

// Return to Wallet/App: issuerSig, didDoc, docHash, capID (see "Backend ↔ Wallet contract" below for exact JSON format)
```

**Step 3: Wallet/App creates and signs transaction**
```go
import (
    "context"
    "github.com/pilacorp/go-credential-sdk/didv2/did"
    "github.com/pilacorp/go-credential-sdk/didv2/didcontract"
    "github.com/pilacorp/go-credential-sdk/didv2/signer"
)

// Wallet/App: Receive response from Backend
// issuerSig, didDoc, docHash, capID from Backend API

ctx := context.Background()

// Initialize DID Signer (using key pair from Step 1)
didSigner, _ := signer.NewDefaultProvider(didPrivateKeyHex)

// Initialize Contract Client
contractClient, _ := didcontract.NewContract(&didcontract.Config{
    RPCURL:          "https://rpc-new.pila.vn",
    ContractAddress: "0x75e7b09a24bce5a921babe27b62ec7bfe2230d6a",
    ChainID:         704,
})

// Create Transaction
createDIDReq := &didcontract.CreateDIDRequest{
    IssuerAddress: issuerAddr,
    IssuerSig:     issuerSig,
    DocHash:       docHash,
    DIDType:       did.DIDTypePeople,
    CapID:         capID,
    Nonce:         0, // Set manually or sync from blockchain
}

txResult, _ := contractClient.CreateDIDTx(ctx, createDIDReq, didSigner)

// Submit txResult.TxHex to blockchain
```

#### Backend ↔ Wallet contract (Split Flow)

To integrate without ambiguity, agree on the following.

**Who derives what**

| Value | Meaning | Who derives | How |
|-------|--------|--------------|-----|
| `didAddr` | Ethereum address of the DID (from DID public key) | Wallet: from key pair. Backend: from request. | Wallet: `keyPair.GetAddress()`. Backend: `did.AddressFromPublicKeyHex(didPublicKeyHex)` |
| `issuerAddr` | Ethereum address of the Issuer | Backend | `issuerSigner.GetAddress()` |
| `didIdentifier` | Full DID string | Backend | `did.ToDID("did:nda", didAddr)` → e.g. `did:nda:0x...` |

**Backend response to Wallet (API contract)**

Backend returns a JSON body with the following shape. Wallet uses these fields to build `CreateDIDRequest` and call `CreateDIDTx`.

| Field | Format | Description |
|-------|--------|-------------|
| `issuerSignature` | Object with `r`, `s`, `v` | ECDSA signature from Issuer. `r`, `s`: 32-byte hex strings (64 hex chars, optional `0x`). `v`: number 27 or 28. |
| `docHash` | Hex string | Keccak256 hash of canonicalized DID Document. 32 bytes = 64 hex chars, optional `0x`. |
| `capID` | Hex string | Capability ID for this issuance. 32 bytes = 64 hex chars, optional `0x` (e.g. 66 chars with `0x`). |
| `issuerAddress` | Hex string | Issuer Ethereum address (20 bytes, e.g. `0x...`). |
| `didIdentifier` | String | Full DID (e.g. `did:nda:0x...`). Optional; Wallet can derive from its `didAddr`. |

**Example API response (Backend → Wallet)**

```json
{
  "issuerSignature": {
    "r": "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    "s": "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
    "v": 27
  },
  "docHash": "0xa1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456",
  "capID": "0x0000000000000000000000000000000000000000000000000000000000000001",
  "issuerAddress": "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
  "didIdentifier": "did:nda:0x1234567890123456789012345678901234567890"
}
```

Wallet maps this to `CreateDIDRequest`: set `IssuerSig` from `issuerSignature` (R, S as `*big.Int` from hex, V as `*big.Int`), `DocHash`, `CapID`, `IssuerAddress`, `DIDType`, and `Nonce` (from chain or your logic).

For complete working examples, see:
- `examples/single_service/main.go` - Single-service flow
- `examples/split_service/main.go` - Split issuer/DID owner flow

---

## Updating a DID's verification methods

A key reaches the chain only through an attribute: `setDocumentHash` anchors a hash, and nothing a resolver reading the chain can rebuild a key from. Change verification methods with the `attribute` package, which returns the new document, its hash and the attribute that writes the change:

| Helper | Attribute |
|---|---|
| `attribute.AddVerificationMethod` | `key/N` of the new method |
| `attribute.RevokeVerificationMethod` | `key/N`, with the `revoked` block |
| `attribute.AddVerificationMethodPurposes` / `RemoveVerificationMethodPurposes` | `key/N` of that method |
| `attribute.RotateVerificationMethod` | `vm`, every method (two change) |

did-registrar refuses a document that changes a method its attribute does not write, so take the attribute from the same `Update` as the document.

Two signers can write it:

- **The issuer**, holding its own key: `GenerateSetAttributeByIssuerTransaction` (`setAttributeByIssuer`).
- **The DID itself**, holding its own key: the issuer signs a `CAP_UPDATE` with `GenerateUpdateCapability`, the DID signs `setAttribute` with `GenerateSetAttributeTransaction`. A `GenerateIssuerSignature` output is a `CAP_CREATE` and the contract refuses it for an update.

A capability names no document and no nonce: it covers every later update of that DID until the issuer revokes its `capId` or bumps its epoch. Mint one per update if each update needs the issuer's approval.

### One transaction per chain

A DID anchored on several chains needs one transaction per chain, each with that chain's id, registry address and nonce, and all committing to the same `DocHash`. Build one generator per chain.

#### What authen-service returns

Three routes give what a transaction is signed with. They take the issuer's credential (`Authorization` or `x-api-key`) and answer only chains granted to it. `{code}` is the chain code from the catalog.

| Route | Response body |
|---|---|
| `GET /api/v3/chains/{code}/signing-params` | `{"evm_chain_id":"704","did_registry":"0x5fbd…0aa3"}` |
| `GET /api/v3/chains/{code}/accounts/{address}/nonce` | `{"nonce":"5"}` |
| `GET /api/v3/chains/{code}/issuers/{address}/capability-epoch` | `{"capability_epoch":"0"}` |

The gateway writes protobuf JSON: field names are snake_case, every 64-bit integer is a JSON **string**, and a zero is still written (`"0"`). Decode with `,string` tags. A struct with no tag, or one guessing `chainId` or `capabilityEpoch`, decodes to an error or to 0 and signs at nonce or epoch 0.

The nonce is per address: read it for the address that **signs the transaction**. That is the DID's address when the DID signs (`setAttribute`) and the issuer's address when the issuer signs (`setAttributeByIssuer`). The capability epoch is always the issuer's.

#### Submitting

`POST /api/v3/did/{did}/document`, with the full DID (`did:nda:0x…`) in the path and the issuer's credential:

```json
{
  "document": { "id": "did:nda:0x…", "verificationMethod": [ … ] },
  "transactions": [
    { "chain": "chain-a", "transaction": { "TxHex": "0xf9…", "TxHash": "0x8c…" } },
    { "chain": "chain-b", "transaction": { "TxHex": "0xf9…", "TxHash": "0x41…" } }
  ]
}
```

- `document` is `update.Document`; one transaction per chain the DID is on.
- `TxHex` and `TxHash` are spelled exactly so: that is how authen's proto names them, and `json.Marshal` of a `*didcontract.Transaction` writes them that way. The gateway drops unknown fields without an error. A body with `tx_hex` or `txHex` arrives with an empty transaction, and the registrar refuses it as `CHAIN_TX_UNDECODABLE` without naming the field.
- `TxHash` may be left out. If it is sent, the registrar checks it against the hash of `TxHex`.
- `kind` may be left out. The registrar reads it off the calldata and ignores a kind that is sent.

#### Example

```go
import (
    "bytes"
    "context"
    "encoding/json"
    "fmt"
    "io"
    "net/http"

    "github.com/pilacorp/go-credential-sdk/didv2"
    "github.com/pilacorp/go-credential-sdk/didv2/attribute"
    "github.com/pilacorp/go-credential-sdk/didv2/did"
    "github.com/pilacorp/go-credential-sdk/didv2/didcontract"
    "github.com/pilacorp/go-credential-sdk/didv2/signer"
)

const authenURL = "https://authen.example.com/api/v3"

var apiKey string // the issuer's API key

// The bodies of authen-service's signing routes. 64-bit integers are JSON strings.
type signingParams struct {
    EVMChainID  int64  `json:"evm_chain_id,string"`
    DIDRegistry string `json:"did_registry"`
}

type nonceResp struct {
    Nonce uint64 `json:"nonce,string"`
}

type epochResp struct {
    CapabilityEpoch uint64 `json:"capability_epoch,string"`
}

type chainTx struct {
    Chain       string                   `json:"chain"`
    Transaction *didcontract.Transaction `json:"transaction"` // {"TxHex", "TxHash"}
}

type updateDocumentReq struct {
    Document     *did.DIDDocument `json:"document"`
    Transactions []chainTx        `json:"transactions"`
}

func call(ctx context.Context, method, path string, body []byte, out any) error {
    req, err := http.NewRequestWithContext(ctx, method, authenURL+path, bytes.NewReader(body))
    if err != nil {
        return err
    }
    req.Header.Set("x-api-key", apiKey)
    req.Header.Set("Content-Type", "application/json")

    resp, err := http.DefaultClient.Do(req)
    if err != nil {
        return err
    }
    defer resp.Body.Close()

    if resp.StatusCode != http.StatusOK {
        // The body carries the reason, e.g. the nonce the registrar expects.
        reason, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
        return fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, reason)
    }
    if out == nil {
        return nil
    }

    return json.NewDecoder(resp.Body).Decode(out)
}

// publishUpdate signs one transaction per chain and submits them with the
// document. With didSigner nil the issuer signs (setAttributeByIssuer);
// otherwise the DID signs (setAttribute) under a CAP_UPDATE from the issuer.
func publishUpdate(
    ctx context.Context, didID, didAddr string, update *attribute.Update, chains []string,
    issuerSigner, didSigner signer.SignerProvider,
) error {
    issuerAddr := issuerSigner.GetAddress()
    body := updateDocumentReq{Document: update.Document}

    for _, code := range chains {
        var params signingParams
        if err := call(ctx, http.MethodGet, "/chains/"+code+"/signing-params", nil, &params); err != nil {
            return err
        }

        gen, err := didv2.NewDIDGenerator(
            didv2.WithDIDChainID(params.EVMChainID),
            didv2.WithDIDAddressSMC(params.DIDRegistry),
            didv2.WithIssuerSignerProvider(issuerSigner),
        )
        if err != nil {
            return err
        }

        var tx *didcontract.Transaction

        if didSigner == nil {
            // The issuer sends the transaction: its own nonce.
            var nonce nonceResp
            if err := call(ctx, http.MethodGet, "/chains/"+code+"/accounts/"+issuerAddr+"/nonce", nil, &nonce); err != nil {
                return err
            }

            tx, err = gen.GenerateSetAttributeByIssuerTransaction(ctx, update.DocHash, didAddr, update.Name, update.Value,
                didv2.WithNonce(nonce.Nonce))
        } else {
            // The DID sends the transaction: the DID's nonce, and a capability
            // signed at the issuer's current epoch. Without WithEpoch it is
            // signed at epoch 0, and once the issuer has bumped its epoch the
            // contract recovers another signer and the update reverts.
            var nonce nonceResp
            if err := call(ctx, http.MethodGet, "/chains/"+code+"/accounts/"+didAddr+"/nonce", nil, &nonce); err != nil {
                return err
            }

            var epoch epochResp
            if err := call(ctx, http.MethodGet, "/chains/"+code+"/issuers/"+issuerAddr+"/capability-epoch", nil, &epoch); err != nil {
                return err
            }

            capability, capErr := gen.GenerateUpdateCapability(ctx, didAddr, didv2.WithEpoch(epoch.CapabilityEpoch))
            if capErr != nil {
                return capErr
            }

            tx, err = gen.GenerateSetAttributeTransaction(ctx, update.DocHash, update.Name, update.Value, capability,
                didv2.WithDIDSignerProvider(didSigner), didv2.WithNonce(nonce.Nonce))
        }

        if err != nil {
            return err
        }

        body.Transactions = append(body.Transactions, chainTx{Chain: code, Transaction: tx})
    }

    raw, err := json.Marshal(body)
    if err != nil {
        return err
    }

    return call(ctx, http.MethodPost, "/did/"+didID+"/document", raw, nil)
}
```

Call it with the `Update` from one of the helpers, for example `attribute.RevokeVerificationMethod(&doc, "#key-2", "keyCompromise", time.Time{})`.

The capability is signed per chain because it binds the registry address (not the chain id), and it records that registry: `GenerateSetAttributeTransaction` refuses one signed for another registry address. Two chains whose registries share an address accept the same capability while the issuer's epoch is the same on both. Take the nonce from authen rather than `WithSyncNonce`: the node's pending nonce does not count transactions the registrar has reserved but not yet sent. Read the nonce once per signer per request. A second read before the first transaction is recorded returns the same number.

## Updating an existing DID Document (multi verification methods, metadata, etc.)

To update a DID after it has been registered, you modify the DID Document JSON, hash it, then generate a raw transaction to update the on-chain `docHash`.

There are **two** supported on-chain update methods:

1) **Capability flow (DID owner tx + issuer signature)**: `setDocumentHash(did, docHash, capId, v, r, s)`
2) **Issuer flow (issuer tx)**: `setDocumentHashByIssuer(did, docHash)`

### Step 1: Modify the DID Document

Load the current DID Document (from your resolver/registrar), apply your changes, then compute the new `docHash`:

```go
import "github.com/pilacorp/go-credential-sdk/didv2/did"

var doc did.DIDDocument
// json.Unmarshal(existingDocJSON, &doc)

// Example: mutate verification methods / purposes using SDK helpers
_, _ = doc.AddVerificationMethod(did.VerificationMethod{
    PublicKeyHex: "0x...",
}, []did.VerificationPurpose{did.PurposeAuthentication})

docHash, _ := doc.Hash()
```

### Step 2A (Capability flow): build `setDocumentHash` tx

This is used when the **DID owner** signs the transaction, and the **issuer** authorizes the change via capability signature (`issuerSig`).

> The example below signs `issuerSig` with `GenerateIssuerSignature`, which is a `CAP_CREATE`; the contract checks `setDocumentHash` against a `CAP_UPDATE` and reverts. Neither form writes a key: to change verification methods, use the attribute flow above.

```go
import (
    "context"
    "github.com/pilacorp/go-credential-sdk/didv2"
    "github.com/pilacorp/go-credential-sdk/didv2/issuer"
    "github.com/pilacorp/go-credential-sdk/didv2/signer"
)

ctx := context.Background()

didSigner, _ := signer.NewDefaultProvider("0x...")    // DID private key (tx signer)
issuerSigner, _ := signer.NewDefaultProvider("0x...") // Issuer private key (for issuerSig)

gen, _ := didv2.NewDIDGenerator(didv2.WithIssuerSignerProvider(issuerSigner))

didAddr := "0x..." // ethereum address part of the DID
issuerAddr := issuerSigner.GetAddress()

// issuerSig authorizes the DID update capability (capId/epoch can be synced/controlled via options)
issuerSig, _ := gen.GenerateIssuerSignature(ctx, did.DIDTypePeople, didAddr, issuerAddr)

tx, _ := gen.GenerateSetDocumentHashTransaction(
    ctx,
    docHash,
    didAddr,
    issuerSig,
    didv2.WithDIDSignerProvider(didSigner),
)

// Submit tx.TxHex to the chain
_ = tx
```

### Step 2B (Issuer flow): build `setDocumentHashByIssuer` tx

This is used when the **issuer** signs the transaction and updates the DID’s `docHash` directly:

```go
import (
    "context"
    "github.com/pilacorp/go-credential-sdk/didv2"
    "github.com/pilacorp/go-credential-sdk/didv2/signer"
)

ctx := context.Background()

issuerSigner, _ := signer.NewDefaultProvider("0x...") // Issuer private key (tx signer)
gen, _ := didv2.NewDIDGenerator(didv2.WithIssuerSignerProvider(issuerSigner))

didAddr := "0x..."

tx, _ := gen.GenerateSetDocumentHashByIssuerTransaction(ctx, docHash, didAddr)

// Submit tx.TxHex to the chain
_ = tx
```

After submitting the raw tx, persist the **new DID Document JSON** off-chain (e.g., via your registrar) so resolvers can serve the updated document.

## Configuration Options

### Option Functions

```go
// Network configuration
didv2.WithRPC("https://rpc-testnet-new.pila.vn")
didv2.WithDIDChainID(704)
didv2.WithDIDAddressSMC("0x75e7b09a24bCE5a921bABE27b62ec7bfE2230d6A")
didv2.WithMethod("did:nda")

// Signer configuration
didv2.WithIssuerSignerProvider(issuerSigner)  // Issuer signer (for creating issuer signature)
didv2.WithDIDSignerProvider(didSigner)        // DID signer (for signing transaction)

// Capability configuration
didv2.WithEpoch(0)                    // Set capability epoch manually
didv2.WithSyncEpoch(true)             // Automatically sync epoch from blockchain (requires valid RPC URL)
didv2.WithCapID("0x...")              // Set capability ID manually

// Transaction configuration
didv2.WithSyncNonce(true)             // Automatically sync nonce from blockchain (requires valid RPC URL)

// Complete configuration object
didv2.WithDIDConfig(&didv2.DIDConfig{
    RPC:           "https://rpc-testnet-new.pila.vn",
    ChainID:       704,
    DIDSMCAddress: "0x75e7b09a24bCE5a921bABE27b62ec7bfE2230d6A",
    Method:        "did:nda",
    IssuerSigner: issuerSigner,
    DIDSigner:    didSigner,
    SyncEpoch:     true,  // Requires a valid, accessible RPC URL
    SyncNonce:     true,  // Requires a valid, accessible RPC URL
})

```

The network options can also be passed to a single `Generate…` call. They then
apply to that call only: the transaction is signed for that chain ID and sent to
that contract, and the issuer signature names that contract. A call that
changes the RPC, contract or chain and also syncs the epoch or nonce opens its
own client, to the per-call RPC or else the base one, and closes it before
returning; give the call's context a deadline, as only the deadline bounds that
dial. A call that reads nothing from the chain does not dial.

### Using Configuration Object

```go
config := &didv2.DIDConfig{
    RPC:           "https://rpc-testnet-new.pila.vn",
    ChainID:       704,
    DIDSMCAddress: "0x75e7b09a24bCE5a921bABE27b62ec7bfE2230d6A",
    Method:        "did:nda",
}

didGenerator, err := didv2.NewDIDGenerator(
    didv2.WithDIDConfig(config),
)

```

### Important Notes on SyncEpoch and SyncNonce

**When using `WithSyncEpoch(true)` or `WithSyncNonce(true)`:**

- **RPC URL must be valid and accessible**: These options require a working RPC connection to query the blockchain
- **If RPC is invalid or unavailable**: The SDK will fail when trying to sync epoch/nonce
- **Recommendation**: 
  - If you have a valid RPC URL: Use `WithSyncEpoch(true)` and `WithSyncNonce(true)` for automatic synchronization
  - If RPC is not available: Set `SyncEpoch: false` and `SyncNonce: false`, then manually set `Epoch` and `Nonce` values (default is 0)

**Example with manual epoch/nonce:**
```go
didGenerator, err := didv2.NewDIDGenerator(
    didv2.WithRPC("https://rpc-new.pila.vn"), // Valid RPC
    didv2.WithSyncEpoch(true),                 // Auto-sync epoch
    didv2.WithSyncNonce(true),                 // Auto-sync nonce
)
```

**Example without RPC (manual values):**
```go
didGenerator, err := didv2.NewDIDGenerator(
    // No RPC or invalid RPC
    didv2.WithEpoch(0),    // Set epoch manually (default: 0)
    didv2.WithSyncEpoch(false), // Disable auto-sync
    didv2.WithSyncNonce(false), // Disable auto-sync
    // Nonce will default to 0 if not set
)
```

### Nonce handling with multiple backend instances

If more than one backend instance can create transactions for the **same DID signer** (same address), nonce must be unique per transaction to avoid conflicts and replacement.

- **Recommendation:** Use a **single writer** for each DID signer address: only one process or instance is allowed to create and submit transactions for that address. That process can use `WithSyncNonce(true)` so the SDK fetches the current nonce from the chain before each tx.
- **If you must run multiple instances** that share the same DID signer:
  - Use a **shared nonce store** (e.g. Redis/DB) with atomic increment per signer address, and pass the nonce explicitly (do not use `WithSyncNonce(true)` from multiple writers).
  - Or ensure only one instance submits txs for that address and others only generate issuer signatures (split flow: Backend issues, Wallet holds the key and is the single writer).

**Epoch** is per Issuer address and is read from the chain; multiple instances can all use `WithSyncEpoch(true)` as long as they use the same Issuer, since they only read the current epoch.

---

## Signing W3C Verifiable Credentials with the generated DID

`GenerateDID()` draws **one 32-byte private scalar** and publishes it on two
curves, so a single secret backs both the chain identity and W3C credentials:

| Verification method | Curve | Type | Used for |
|---|---|---|---|
| `#key-1` | secp256k1 | `EcdsaSecp256k1VerificationKey2019` (`publicKeyHex`) | DID transactions, JWT VCs (`ES256K`) |
| `#key-2` | P-256 | `Multikey` (`publicKeyMultibase`) | W3C Data Integrity VCs (`ecdsa-rdfc-2019`, `ecdsa-sd-2023`), JWT VCs (`ES256`) |

`res.Secret.PrivateKeyHex` is that scalar. Feed it to the P-256 signer of the
`credential` module and pin `#key-2` when issuing — the two fragments are
reserved by the generator, so extra verification methods must use other names.

```go
import (
    "github.com/pilacorp/go-credential-sdk/credential/common/signer"
    "github.com/pilacorp/go-credential-sdk/credential/vc"
    "github.com/pilacorp/go-credential-sdk/didv2"
    "github.com/pilacorp/go-credential-sdk/didv2/did"
)

// 1. Create the DID (submit res.Transaction to the chain as usual).
res, err := didGenerator.GenerateDID(ctx, did.DIDTypePeople, "", nil)
if err != nil {
    return err
}

// 2. The same scalar as a P-256 signer.
p256Signer, err := signer.NewP256ProviderFromHex(res.Secret.PrivateKeyHex)
if err != nil {
    return err
}

// 3. Issue a Data Integrity credential bound to #key-2. The resolver must
//    serve the DID document once the transaction is confirmed.
cred, err := vc.ParseJSONCredential(rawCredentialJSON) // "issuer": res.DID
if err != nil {
    return err
}
err = cred.AddProofByProvider(p256Signer,
    vc.WithVerificationMethodKey("#key-2"),
    vc.WithResolver(resolver))
```

For selective disclosure use `vc.ParseECDSASDCredential` and pass mandatory
paths.

For a JWT VC, **always pin the verification method to the signer's curve**.
When no key is pinned the SDK picks the highest active `#key-N` in
`assertionMethod`, which on a generated DID is `#key-2` (P-256). Signing with
the secp256k1 `NewDefaultProvider` against that header produces `alg: ES256`
/ `kid: #key-2` over an `ES256K` signature, and verification fails.

```go
// secp256k1 → #key-1, ES256K
k1Signer, err := signer.NewDefaultProvider(res.Secret.PrivateKeyHex)
if err != nil {
    return err
}
jwtCred, err := vc.NewJWTCredential(vcc,
    vc.WithVerificationMethodKey("#key-1"),
    vc.WithResolver(resolver))
if err != nil {
    return err
}
err = jwtCred.AddProofByProvider(k1Signer)

// P-256 → #key-2, ES256 (p256Signer from step 2 above)
jwtCred, err = vc.NewJWTCredential(vcc,
    vc.WithVerificationMethodKey("#key-2"),
    vc.WithResolver(resolver))
if err != nil {
    return err
}
err = jwtCred.AddProofByProvider(p256Signer)
```

See the root [README](../README.md) for the credential API.

## Sub-DID

A Sub-DID is a DID created under a root DID. When you hold the root DID's
key, create the Sub-DID with `subdid.GenerateSubDID` and register it through
`POST /api/v3/sub-did/register`. The route takes no credentials: the root's
`rootConsent` signature is the authority.

```go
import (
    "github.com/pilacorp/go-credential-sdk/didv2/did"
    "github.com/pilacorp/go-credential-sdk/didv2/signer"
    "github.com/pilacorp/go-credential-sdk/didv2/subdid"
)

// The root DID's primary key.
rootSigner, err := signer.NewDefaultProvider(rootPrivateKeyHex)
if err != nil {
    return err
}

// The Sub-DID's key, derived from the root key and subID: the same key the
// platform derives for CreateSubDID. Keep subID to derive it again.
subKey, err := subdid.DeriveSubDIDKey(rootPrivateKeyHex, subID)
if err != nil {
    return err
}
subSigner, err := signer.NewDefaultProvider(subKey.GetPrivateKeyHex())
if err != nil {
    return err
}

res, err := subdid.GenerateSubDID(rootDID, subID, subKey.GetPublicKeyHex(), did.DIDTypePeople, nil, rootSigner, subSigner)
if err != nil {
    return err
}

body := map[string]any{
    "document":  res.Document,
    "type":      res.Type,
    "signature": res.Signature,
}
// POST body to /api/v3/sub-did/register, with no credentials
```

| Parameter | Meaning |
|---|---|
| `rootDID` | The root DID. It becomes the Sub-DID's `controller` and gives the Sub-DID its method and network. |
| `subID` | The Sub-DID's id under the root: 8–64 characters of `A-Z a-z 0-9 _ -`, case-sensitive. Required. Written to `didDocumentMetadata.subId`; derive the key from the same value with `DeriveSubDIDKey`. |
| `subPublicKeyHex` | The Sub-DID's compressed secp256k1 public key. It becomes `#key-1`, and its address is the Sub-DID. |
| `didType` | The Sub-DID's type, sent as `type`. |
| `metadata` | Extra values for `didDocumentMetadata`, or `nil`. `subId`, `type` and `rootConsent` are always set by `GenerateSubDID`. |
| `rootSigner` | The root DID's primary key (`#key-1`). It only signs the string `"Sub-DID " + subDID` and never sees the document. |
| `subSigner` | The key of `subPublicKeyHex`. It signs the document. |

`subdid.WithSubDIDVerificationMethods(specs...)` publishes secondary keys next
to `#key-1`.

A key kept in an HSM or Vault works through your own `signer.SignerProvider`:
`Sign` receives the 32-byte digest to sign as is and returns `r ‖ s ‖ v`. A
browser wallet that only offers `personal_sign` cannot act as one, because it
hashes the digest again.

### Verifying a Sub-DID

A verifier keeps its own per-chain configuration: for each catalog chain code,
the EVM chain id, an RPC client and that chain's DIDRegistry address. Contract
addresses are never taken from a response.

```go
didClient, err := ethclient.Dial("https://rpc-did.example")
if err != nil {
    return err
}
traceClient, err := ethclient.Dial("https://rpc-trace.example")
if err != nil {
    return err
}

verifier, err := subdid.NewVerifier(
    subdid.Chain{Code: "did", EVMChainID: 704, DIDRegistry: common.HexToAddress("0x..."), Client: didClient},
    subdid.Chain{Code: "trace", EVMChainID: 705, DIDRegistry: common.HexToAddress("0x..."), Client: traceClient},
)
if err != nil {
    return err
}

// proof is GET /api/v3/sub-did/{did}/proof decoded into subdid.ProofResponse;
// doc is the resolved Sub-DID document, or nil for a revoked Sub-DID.
res, err := verifier.VerifySubDID(ctx, subdid.VerifyRequest{
    SubDID:   subDID,
    Document: doc,
    Proof:    &proof,
    Chain:    "trace",
})
```

`VerifySubDID` checks one chain per call; call it once for each chain you
trust. On the chain named by `Chain` it:

1. checks that the proof answers for `SubDID` under a root with the same prefix;
2. takes the proof's entry for that chain (none → `ErrNotAnchored`; retry later
   or check another chain);
3. picks the leaf by the entry's `status`: `activated` needs `Document`
   (`ErrDocumentRequired` without it) and checks it with `ValidateSubDID` and
   `VerifyRootConsent`, then uses its `DocHash`; `deactivated` uses `RevokedLeaf`;
4. folds `path` onto the leaf and compares it with the entry's `root`
   (`proof_mismatch`);
5. checks the node's chain id (`ErrChainMismatch`), reads the receipt of the
   entry's `tx_hash`, decodes its `BatchSubtreesAnchoredByWriter` events from the
   configured DIDRegistry, takes the last one for the root DID and tree index,
   compares its root, and checks that its writer still holds
   `SUBTREE_WRITER_ROLE`.

The result is `StatusActive`, `StatusRevoked`, or `StatusInvalid` with one of
these `Reason` values: `response_mismatch`, `id_mismatch`, `consent_invalid`,
`no_anchor`, `root_mismatch`, `writer_revoked`, `proof_mismatch`. A chain that
cannot be read is an error wrapping `ErrChainUnavailable`, never
`StatusInvalid`; when the node does not know the entry's `tx_hash`, the error
also wraps `ethereum.NotFound`. A Sub-DID whose root is deactivated has no
proof: the proof call answers `DID_DEACTIVATED`, which a verifier treats as
invalid.

- The verifier checks the anchoring the proof names. It does not show that no
  later anchoring replaced that root: a proof fetched before a revoke still
  verifies until you fetch a new one.
- The writer's role is read at the latest block. Once the old writer loses its
  role, a proof it anchored reads `writer_revoked` until that tree changes and
  is anchored again; fetching a new proof does not help before then.

## Signer Providers

The SDK uses a `SignerProvider` interface for signing capability payloads. You can implement your own signer or use the provided default implementation.

### SignerProvider Interface

```go
type SignerProvider interface {
    Sign(payload []byte) ([]byte, error)
    GetAddress() string
}

```

### Default Provider

```go
import "github.com/pilacorp/go-credential-sdk/didv2/signer"

// Create a default provider from a private key
signerProvider, err := signer.NewDefaultProvider("0x...") // private key hex
if err != nil {
    log.Fatalf("Failed to create signer: %v", err)
}

```

### Custom Signer Implementation

You can implement your own signer provider for different authentication mechanisms (e.g., HSM, hardware wallet, remote signing service):

```go
type CustomSigner struct {
    // Your signing mechanism
}

func (cs *CustomSigner) Sign(payload []byte) ([]byte, error) {
    // Implement your signing logic
    // Must return a 65-byte signature: [r (32 bytes)][s (32 bytes)][v (1 byte)], v 0/1 or 27/28.
    // A high s is accepted: for transactions, issuer and capability signatures and Sub-DID
    // signatures the SDK writes (r, n-s) with the other v, since the chain requires a low s.
    signature := yourSigningFunction(payload)
    return signature, nil
}

func (cs *CustomSigner) GetAddress() string {
    // Return the Ethereum address of the signer
    return "0x..."
}

```

---

## DID Types

The SDK supports the following DID types:

- `did.DIDTypePeople` - For people/individuals
- `did.DIDTypeItem` - For items/products
- `did.DIDTypeLocation` - For locations
- `did.DIDTypeActivity` - For activities

---

## API Reference

### Core Functions

#### `NewDIDGenerator(options ...DIDOption) (*DIDGenerator, error)`

Creates a new DID generator instance with the provided configuration options.

#### `GenerateDID(ctx, didType, hash, metadata, options ...) (*DIDTxResult, error)`

Generates a new DID with an automatically generated key pair. Returns DID identifier, document, transaction, and secret (private key).

#### `GenerateDIDTX(ctx, didType, didPublicKeyHex, hash, metadata, options ...) (*DIDTxResult, error)`

Creates a transaction to register a DID from an existing public key. Use this when you already have a key pair.

#### `GenerateIssuerSignature(ctx, didType, didAddr, issuerAddr, options ...) (*issuer.Signature, error)`

Generates an issuer signature for a DID. Used in split issuer/DID owner flow.

#### `GenerateDIDCreateTransaction(ctx, didType, docHash, didAddr, issuerAddr, issuerSig, options ...) (*didcontract.Transaction, error)`

Generates a DID create transaction from issuer signature and document hash.

---

## Security Best Practices

- **Store Private Keys Securely**: Use encrypted vaults, HSMs, or secure key management systems
- **Use Environment Variables**: Store sensitive configuration (RPC URLs, API keys) in environment variables
- **Never Commit Keys**: Never commit private keys or sensitive credentials to version control
- **Validate Metadata**: Always validate and sanitize metadata before submission
- **Use SyncEpoch and SyncNonce carefully**: Enable automatic synchronization only when you have a valid and accessible RPC URL. If RPC is invalid or unavailable, set these to `false` and use manual epoch/nonce values (default is 0)
- **Implement Custom Signers**: For production, implement custom signer providers that use secure key storage
- **Separate Issuer and DID Keys**: In split flow, ensure issuer keys and DID keys are stored in separate secure environments

---

## Error Handling

The SDK returns descriptive errors for common failure scenarios:

- Missing required configuration (RPC, contract address, issuer signer)
- Invalid key pair or signature format
- Blockchain transaction failures
- Network errors when syncing epoch/nonce
- Invalid public key format (compressed/uncompressed)

Always check and handle errors appropriately:

```go
generatedDID, err := didGenerator.GenerateDID(ctx, ...)
if err != nil {
    // Handle error appropriately
    log.Printf("Error: %v", err)
    return err
}
```

## Notes

- **SDK does not submit transactions**: The SDK only creates raw transactions (`TxHex`). You must submit them to the blockchain using:
  - Web3 client (`eth_sendRawTransaction`)
  - Custom API Backend
  - Blockchain explorer API

- **Transaction lifecycle**: The SDK does not manage transaction status (success/failure) on the blockchain. You need to track this separately.

- **Key pair generation**: In Model 2 (split flow), Wallet/App must generate the key pair first before calling Backend to get issuer signature.

- **SyncEpoch and SyncNonce require valid RPC**: 
  - `WithSyncEpoch(true)` and `WithSyncNonce(true)` require a valid, accessible RPC URL
  - If RPC is invalid or unavailable, these operations will fail
  - **Solution**: Set `SyncEpoch: false` and `SyncNonce: false`, then manually set `Epoch` and `Nonce` values (default is 0)
