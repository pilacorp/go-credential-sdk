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
import (
    "github.com/pilacorp/go-credential-sdk/didv2"
    "github.com/pilacorp/go-credential-sdk/didv2/did"
    "github.com/pilacorp/go-credential-sdk/didv2/issuer"
)

// Backend: Receive DID public key from Wallet/App
didPublicKeyHex := "0x..." // From Wallet/App request

// Initialize DID Generator
didGenerator, _ := didv2.NewDIDGenerator(
    didv2.WithIssuerSignerProvider(issuerSigner),
)

// Generate DID Document. GenerateDIDTX validates for you; when building the
// document yourself, call Validate before hashing so a duplicate or empty VM
// id never reaches the chain.
didDoc := did.GenerateDIDDocument(didPublicKeyHex, didIdentifier, "", issuerDID, did.DIDTypePeople, metadata)
if err := didDoc.Validate(); err != nil {
    return err
}
docHash, err := didDoc.Hash()
if err != nil {
    return err
}

// The issuer signs over the CapID and the Wallet's transaction carries it, so
// make it here and return it with the signature.
capID, err := issuer.GenerateCapID()
if err != nil {
    return err
}

// Generate Issuer Signature, once the document stands.
issuerSig, err := didGenerator.GenerateIssuerSignature(
    ctx,
    did.DIDTypePeople,
    didAddr,
    issuerAddr,
    didv2.WithCapID(capID),
)
if err != nil {
    return err
}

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
| `docHash` | Hex string | Keccak256 hash of canonicalized DID Document. 32 bytes = 64 hex chars, optional `0x`. [What it covers](#what-the-document-hash-covers). |
| `capID` | Hex string | Capability ID for this issuance. 32 bytes = 64 hex chars, optional `0x` (e.g. 66 chars with `0x`). |
| `issuerAddress` | Hex string | Issuer Ethereum address (20 bytes, e.g. `0x...`). |
| `didIdentifier` | String | Full DID (e.g. `did:nda:0x...`). Optional; Wallet can derive from its `didAddr`. |

**Example API response (Backend → Wallet)**

```json
{
  "issuerSignature": {
    "r": "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    "s": "0x2bcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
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

| What the update changes | Attribute |
|---|---|
| One method, with an id `#key-N` | `key/N`, that method's record |
| Two methods or more | `vm`, the records of every method in the document |
| One method with another id, such as `#auth` | `vm` |
| No method, only metadata | `key/N` of any one `#key-N` method, or `vm` when there is none ([how](#publish-the-changed-document)) |

The attribute follows from what changed, not from the helper. `RevokeVerificationMethod` revokes a key in every method that holds it, so it gives `vm` when two methods change. `RotateVerificationMethod` adds one method and revokes another, so it always gives `vm`. The other helpers are `AddVerificationMethod`, `AddVerificationMethodPurposes` and `RemoveVerificationMethodPurposes`.

The registrar, the service that takes the transactions and publishes the documents, refuses a document that changes a method its attribute does not write, so take the attribute from the same `Update` as the document.

A helper makes one change, and returns an error when `Validate` still refuses the document after it, also for a method the change does not touch. Revoking one of two methods that [show a private key](#what-a-method-may-publish) is refused for the other. Make every change in the document, such as `doc.RevokeVerificationMethod` for each, then [publish it](#publish-the-changed-document) with `BundleAttribute`, or with `KeyAttribute` when at most one method changed. Do not correct a method in the document and then call a helper: when the helper gives the `key/N` of another method, that attribute does not write your correction.

Read the document right before each change, once the DID's previous update is confirmed. The registrar does not refuse every update made from an older document: a `vm` attribute drops a method added in between, `AddVerificationMethod` can take the same `#key-N` and replace it, and purposes or metadata changed in between can go back to their old values. After `TARGET_BUSY`, read the document and make the change again; do not send the same request again.

A `JsonWebKey` method cannot be published yet: a helper that has to write one returns `attribute.ErrJsonWebKeyNotAccepted`.

Two signers can write it:

- **The issuer**, holding its own key: `GenerateSetAttributeByIssuerTransaction` (`setAttributeByIssuer`).
- **The DID itself**, holding its own key: the issuer signs a `CAP_UPDATE` with `GenerateUpdateCapability`, the DID signs `setAttribute` with `GenerateSetAttributeTransaction`. A `GenerateIssuerSignature` output is a `CAP_CREATE` and the contract refuses it for an update.

An older registrar takes only `setAttributeByIssuer`. Check that yours takes `setAttribute` before you use the second way.

A capability names no document and no nonce: it covers every later update of that DID until the issuer revokes its `capId` or bumps its epoch. A used capability is public in the transaction and stays valid; minting a new one does not end it. For approval per update, the issuer must also call `revokeCapability(capId)` on each chain's registry after use. This SDK builds no transaction for it.

### One transaction per chain

A DID anchored on several chains needs one transaction per chain, each with that chain's id, registry address and nonce, and all committing to the same `DocHash`. Build one generator per chain.

#### What the signing routes return

Three routes give what a transaction is signed with. They, and the route under [Submitting](#submitting), need a gateway that has them. They take the issuer's credential (`Authorization` or `x-api-key`) and answer only chains granted to it. `{code}` is the chain code from the catalog.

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
    { "chain": "chain-a", "transaction": { "TxHex": "f9…", "TxHash": "0x8c…" } },
    { "chain": "chain-b", "transaction": { "TxHex": "f9…", "TxHash": "0x41…" } }
  ]
}
```

- `document` is `update.Document`; one transaction per chain the DID is on.
- `TxHex` and `TxHash` are spelled exactly so: that is how the gateway's proto names them, and `json.Marshal` of a `*didcontract.Transaction` writes them that way. The gateway drops unknown fields without an error. A body with `tx_hex` or `txHex` arrives with an empty transaction, and the registrar refuses it as `CHAIN_TX_UNDECODABLE` without naming the field.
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

const gatewayURL = "https://gateway.example.com/api/v3"

var apiKey string // the issuer's API key

// The bodies of the signing routes. 64-bit integers are JSON strings.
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
    req, err := http.NewRequestWithContext(ctx, method, gatewayURL+path, bytes.NewReader(body))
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

The capability is signed per chain because it binds the registry address (not the chain id), and it records that registry: `GenerateSetAttributeTransaction` refuses one signed for another registry address. Two chains whose registries share an address accept the same capability while the issuer's epoch is the same on both. Take the nonce from the gateway rather than `WithSyncNonce`: the node's pending nonce does not count transactions the registrar has reserved but not yet sent. Read the nonce once per signer per request. A second read before the first transaction is recorded returns the same number.

## Updating an existing DID Document (multi verification methods, metadata, etc.)

To update a DID after it has been registered, change its document, then sign the attribute that writes the change. For one change to the verification methods, the helpers of `attribute` above do both. This section is for any other change, such as metadata, or several changes in one update.

`GenerateSetDocumentHashTransaction` and `GenerateSetDocumentHashByIssuerTransaction` are deprecated: the registrar refuses their transactions for a document update.

### Modify the DID Document

Load the current DID Document (from your resolver/registrar) and apply your changes:

```go
import "github.com/pilacorp/go-credential-sdk/didv2/did"

var doc did.DIDDocument
// json.Unmarshal(existingDocJSON, &doc)
// An object in @context is kept: its entry in doc.Context is its canonical JSON text.

// Example: mutate verification methods / purposes using SDK helpers
if _, err := doc.AddVerificationMethod(did.VerificationMethod{
    PublicKeyHex: "0x...",
}, []did.VerificationPurpose{did.PurposeAuthentication}); err != nil {
    return err
}
```

#### What a method may publish

A document on chain is public and stays public. `AddVerificationMethod` and
`RotateVerificationMethod` therefore refuse, and `Validate` refuses in a method
that is not revoked:

- a `publicKeyMultibase` without the header, length and form of a public key:
  P-256, P-384, Ed25519, BLS12-381 or SM2 as CID 1.0 §2.2.2 encodes them, or a
  compressed secp256k1 key. A private key written as a Multikey has another
  header. Only P-256, P-384 and secp256k1 are checked to be on their curve, and
  any 32 bytes pass as Ed25519;
- a `publicKeyHex` with 57 to 64 hex digits after leading zeros, the size of a
  private key, whatever other characters it holds (the letters a to f of other
  words count as digits). It is not checked to be a public key;
- an `id` with a character a DID URL cannot hold, or with two `#` (DID Core 1.0
  §3.2), such as `#key 2` or `#x#y`.

If a published document already shows a private key, revoke the method that shows
it and every method that holds its public key: they are different keys to this
package. `#key-1` and the P-256 method of a DID made by `GenerateDID` share one
private key. Call `doc.RevokeVerificationMethod` for each with the reason `keyCompromise`,
then publish the document once. Another reason, such as the `superseded` that a
rotation writes by default, lets a verifier that accepts that reason keep the key.

A public key that is only written in a wrong form, such as an uncompressed
Multikey, did not leak: publish the key in an accepted form, or remove that method
and its entries in the purpose lists. Set a list to nil when that was its only
entry. Revoking the method can also revoke the other methods of the key.

Give a method with a wrong `id` another one, or revoke it when the `id` has a
single `#`. `Validate` accepts a method once it is revoked, because the registrar
refuses a document that drops a revoked key. Never mark a key revoked to get a new
document past `Validate`.

The document's `id`, its `controller` and the `controller` of every method, revoked
or not, must be DIDs (DID Core 1.0 §5.1.1, §5.1.2, §5.2; syntax in §3.1).
`Validate` refuses anything else, so an update of a published document that has a
wrong `controller` is refused until it is corrected; an update cannot change `id`.
An empty `Controller` passed to `AddVerificationMethod` or
`RotateVerificationMethod` becomes the document's `id`. A method passed to
`GenerateDIDDocument`, or with `WithVerificationMethods` or
`WithSubDIDVerificationMethods`, must have it set.

- For a method, set its `controller` to the document's `id` and publish the document
  with `BundleAttribute`, or with `KeyAttribute` of that method when no other method
  changed. When another method has another DID as its `controller`, `BundleAttribute`
  refuses the document and only `KeyAttribute` works.
- For the document, set `controller` to the DID of the issuer that registered it, or
  to the document's own `id` when the DID is its own issuer. The registrar refuses
  the document's `id` in an update that another issuer authorizes. No attribute
  carries this member: whether an update may correct it is up to the service that
  receives the document.
- DID Core 1.0 §5.1.2 lets a document leave its `controller` out. `Validate` does
  not: `DIDDocument` would write and hash it as `"controller":""`.

CID 1.0 §2.3.1 and §2.3.2 ask for one or more methods in `authentication` and in
`assertionMethod` when they are present. `GenerateDIDDocument` lists `#key-1` in
both, and `RemoveVerificationMethodPurposes` refuses to take the last method out:
to move a purpose, grant it to the other method first. `Validate` refuses an empty
list and accepts a document without the list.

To repair a published document that has an empty list, set the list to nil, which
leaves the property out: no key gets more authority. Or give the purpose to a
method, before you revoke or rotate a key: a revoked key takes no purpose, and a
new key gets only those of the old one.

An HTTP API can write a list that the document leaves out as `[]`. Set it to nil before you validate a document read there.

#### Revoke or rotate a key

`RevokeVerificationMethod` and `RotateVerificationMethod` act on the key, not on
one method. When a document publishes a key in several forms, such as
`publicKeyHex` at `#key-1` and `publicKeyJwk` in a `JsonWebKey` method, all of
them get the same `revoked` time and reason:

- Revoking the `JsonWebKey` method also revokes `#key-1`. To retire one form only,
  remove its purposes with `RemoveVerificationMethodPurposes`, once another method
  is listed for each of them.
- The `Multikey` method that `GenerateDID` adds is another key, on P-256, and is
  not revoked with `#key-1`. It comes from the same private key, so when that
  private key leaks, revoke that method as well.
- One call can change several methods. The update you send to the registrar must
  carry every method whose value changed, with the time and reason read from the
  document after the call: they can differ from the arguments when a form was
  already revoked.
- The verifiers of this SDK refuse a revoked key from its `revoked` time on,
  whatever the reason (CID 1.0 §2.2), for everything it signed, before that time
  too. **From the time a rotation gives, now by default, what the old key signed
  verifies only for verifiers that accept its reason**, `superseded` by default:
  they pass `vc.WithAcceptRevokedKeys("superseded")`,
  `vp.WithAcceptRevokedKeys("superseded")` or, for `digitalcredential`,
  `didresolver.AcceptRevokedKeys("superseded")`. For everyone else, issue
  those credentials, and the status lists the old key signed, again: a new
  document signed with the new key, since a proof added to the old JSON-LD one
  leaves the old proof there and every proof must verify. A `revokedAt` ahead of
  now leaves time for that. This SDK no longer picks the old key to sign with; a
  token built before the change can still be signed, so build it again. Those
  calls refuse `keyCompromise` and a revocation with no reason; only a rule the
  verifier writes itself (`vc.WithAcceptKey`) can accept one. A rotation
  writes no `expires`, so a verifier that accepts the reason accepts the old key
  for good.
- v1.10.0 revoked only the method named. When it left one form revoked and
  another in force, call `RevokeVerificationMethod` with the id of either: every
  form then has one time and one reason, which the next bullet gives and which
  you read from the document. `RotateVerificationMethod` refuses that key with
  `ErrAlreadyRevoked`.
- When a form of the key is already revoked, every form gets the earliest time and
  the hardest reason among those in the document: `keyCompromise`, then no reason,
  then any other. The time and reason you pass do not count, unless you pass
  `keyCompromise`: that is then the reason, and a time still ahead becomes the one
  you pass if that is earlier. The time you pass, or the
  current time, is written in UTC with the fraction of a second dropped, and so
  is the `revoked` time of a method you pass to `AddVerificationMethod`,
  `RotateVerificationMethod` or `NewVerificationMethods`, which
  `GenerateDIDDocument`, `WithVerificationMethods` and
  `subdid.WithSubDIDVerificationMethods` go through. A time taken from the
  document keeps its zone and fraction, and no time in it is moved later.
- Rotating adds the new key in the one form you pass. When the old key also had
  a `JsonWebKey` method, add the one of the new key with
  `AddVerificationMethod`.

```go
if err := doc.RevokeVerificationMethod("#key-1", "keyCompromise", time.Time{}); err != nil {
    return err
}
for _, vm := range doc.VerificationMethod {
    if vm.Revoked != nil {
        // The values to send to the registrar for this method.
        fmt.Println(vm.Id, vm.Revoked.Format(time.RFC3339Nano), vm.RevocationReason)
    }
}
```

Revoking a method does not stop a leaked DID key from sending updates under a capability it already has. The issuer must revoke each of those `capId`s, or call `bumpCapabilityEpoch`, which ends every capability that issuer has signed for that registry, used or not, including a `CAP_CREATE` signature not yet sent.

### Publish the changed document

Take the attribute from the changed document: `KeyAttribute` when at most one method changed and there is a `#key-N` method to write (the changed one, or any one when only metadata changed), `BundleAttribute` otherwise.

The record gives a revocation time in UTC. Put the `revoked` time of every method the attribute writes in UTC before `Hash`, so the document and the record state it in the same text.

To check a document against `DocHash`, hash the document that was submitted. One rebuilt from the attribute can hash differently: the hash also covers `@context`, `didDocumentMetadata` and the order of `authentication` and `assertionMethod`, which the record does not carry.

```go
import "github.com/pilacorp/go-credential-sdk/didv2/attribute"

for i := range doc.VerificationMethod {
    if vm := &doc.VerificationMethod[i]; vm.Revoked != nil {
        at := vm.Revoked.UTC()
        vm.Revoked = &at
    }
}

name, value, err := attribute.BundleAttribute(&doc)
if err != nil {
    return err
}

docHash, err := doc.Hash()
if err != nil {
    return err
}

update := &attribute.Update{Document: &doc, DocHash: docHash, Name: name, Value: value}
```

`BundleAttribute` writes every method, so the loop above may touch them all. With `KeyAttribute`, put only that method's time in UTC. The registrar compares the instants, so it accepts another method's time in a new text, but no record carries that text.

A `vm` attribute replaces the whole list of methods. Read the document right before the change, as in [Updating a DID's verification methods](#updating-a-dids-verification-methods).

Sign and submit `update` as in [One transaction per chain](#one-transaction-per-chain).

### What the document hash covers

For an implementation without this package. `Hash` is Keccak-256 over the JCS form (RFC 8785) of these members only:

- of the document: `@context`, `verificationMethod`, `authentication`, `assertionMethod` and `didDocumentMetadata`, each `null` when left out, and `id` and `controller`, each `""` when left out or `null`. An `@context` that is one string is hashed as a list of that string, and a `null` in the list as `""`;
- of a method: `id`, `type` and `controller`, each `""` when left out or `null`, and `publicKeyHex`, `publicKeyJwk`, `publicKeyMultibase`, `revoked` and `revocationReason`, each left out when empty or `null`.

`revoked` is written with at most nine digits in the fraction of a second, the rest cut off, without trailing zeros there, and with `Z` for a zero offset. Any other member of the document or of a method is not covered; everything inside `publicKeyJwk`, `didDocumentMetadata` and an object in `@context` is.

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
didv2.WithCapID("0x...")              // Set capability ID manually; the split flow requires it (see Model 2)

// Transaction configuration
didv2.WithNonce(0)                    // Set the nonce of the account that signs, the DID's or the issuer's; pass it per call
didv2.WithSyncNonce(true)             // Automatically sync nonce from blockchain (requires valid RPC URL)

// Complete configuration object
didv2.WithDIDConfig(&didv2.DIDConfig{
    RPC:           "https://rpc-testnet-new.pila.vn",
    ChainID:       704,
    DIDSMCAddr:    "0x75e7b09a24bCE5a921bABE27b62ec7bfE2230d6A",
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
returning. A call that reads nothing from the chain does not dial.

Each connect and each read of the chain ends at the deadline of the call's
context, or without one after at most 30 seconds. In the error `errors.As` usually
finds a `net.Error` whose `Timeout()` is true. It does not, for example, behind a
silent SOCKS5 proxy with a ws URL, when the node stalls in the body of an error
answer, or when the context has a cause of its own. One call can take several of
them, so give the context a deadline when the whole call has to end in time;
cancelling the context does not end a ws handshake with a silent node. The text of
such an error leaves out the path, the query and the credentials of the RPC URL,
which can hold an API key. What the node writes, other than the body of an HTTP
error response, is shown, cut, and so is the text of a `ChainClient` of your own: a
URL repeated there shows. The cause stays in the chain, and printing it, as a
`*url.Error`, prints the URL.

### Using Configuration Object

```go
config := &didv2.DIDConfig{
    RPC:           "https://rpc-testnet-new.pila.vn",
    ChainID:       704,
    DIDSMCAddr:    "0x75e7b09a24bCE5a921bABE27b62ec7bfE2230d6A",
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
  - If RPC is not available: leave both off, which is the default, and pass `WithEpoch` and `WithNonce` (0 when not passed)

**Example with an RPC (epoch and nonce read from the chain):**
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
    didv2.WithIssuerSignerProvider(issuerSigner),
)

// Pass both to the call: a nonce belongs to one transaction, and the epoch can change.
res, err := didGenerator.GenerateDID(ctx, did.DIDTypePeople, "", nil,
    didv2.WithEpoch(epoch), // the issuer's current capability epoch
    didv2.WithNonce(0),     // the DID's key is new, so this is its first transaction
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

`GenerateDID()` draws **one 32-byte private scalar** and can publish it on two
curves, so a single secret backs both the chain identity and W3C credentials:

| Verification method | Curve | Type | Used for |
|---|---|---|---|
| `#key-1` | secp256k1 | `EcdsaSecp256k1VerificationKey2019` (`publicKeyHex`) | DID transactions, JWT VCs (`ES256K`) |
| `WithP256Multikey()` (opt-in) | P-256 | `Multikey` (`publicKeyMultibase`) | W3C Data Integrity VCs (`ecdsa-rdfc-2019`, `ecdsa-sd-2023`), JWT VCs (`ES256`) |
| `WithSecp256k1JWK()` (opt-in) | secp256k1, the key of `#key-1` | `JsonWebKey` (`publicKeyJwk`) | VC JOSE (`vc+jwt`, `ES256K`), in the form VC-JOSE-COSE §4.2 requires |

`res.Secret.PrivateKeyHex` is that scalar. Feed it to the P-256 signer of the
`credential` module and pin the P-256 method when issuing.

`#key-1` is always the DID key. Each opt-in method takes the lowest `#key-N` still
free, the P-256 key first and the `JsonWebKey` after it, whatever the order of the
options:

| Options | P-256 | `JsonWebKey` |
|---|---|---|
| P-256 | `#key-2` | |
| `JsonWebKey` | | `#key-2` |
| both | `#key-2` | `#key-3` |
| both, and `WithVerificationMethods` with `#key-3` | `#key-2` | `#key-4` |

The methods you pass with `WithVerificationMethods` keep their ids; `#key-1` there
is refused. When you pass a `#key-N` yourself, take the id of an opt-in method from
`res.Document`: the last method of that `type`, since they come after yours. The
attribute record of a method is named after its id (`#key-3` is `key/3`).

```go
import (
    "github.com/pilacorp/go-credential-sdk/credential/common/signer"
    "github.com/pilacorp/go-credential-sdk/credential/vc"
    "github.com/pilacorp/go-credential-sdk/didv2"
    "github.com/pilacorp/go-credential-sdk/didv2/did"
)

// 1. Create the DID with #key-2 (submit res.Transaction to the chain as usual).
res, err := didGenerator.GenerateDID(ctx, did.DIDTypePeople, "", nil,
    didv2.WithP256Multikey())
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
When no key is pinned the SDK picks the highest `#key-N` in `assertionMethod`
that can sign. On a DID that publishes the P-256 key, and no method of yours with
a higher number, it picks the P-256 key, and signing with the secp256k1
`NewDefaultProvider` fails. On a DID with `#key-1` alone it is `#key-1`. On a DID
that also publishes a `JsonWebKey`, the choice depends on the format: see
`vc.WithVerificationMethodKey` in the SDK README.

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

### VC JOSE and COSE with a `JsonWebKey`

When the key comes from a controlled identifier document, such as a DID
document, VC-JOSE-COSE §4.2 requires a `JsonWebKey` method with the key in
`publicKeyJwk`. `#key-1` (`publicKeyHex`) and `#key-2` (`Multikey`) are not in
that form. `WithSecp256k1JWK()` publishes the secp256k1 key once more in that
form, here at `#key-3`, after the P-256 key:

```go
res, err := didGenerator.GenerateDID(ctx, did.DIDTypePeople, "", nil,
    didv2.WithP256Multikey(),
    didv2.WithSecp256k1JWK())
```

The registrar refuses the attribute record of a `JsonWebKey` method for now. A
new DID with such a method, or an update that adds one, cannot go through it yet, and
`attribute` returns `attribute.ErrJsonWebKeyNotAccepted` for the record.

For an existing DID, add the same method and anchor the updated document. Without
an id it gets the one above the highest `#key-N` of the document, which
`AddVerificationMethod` returns:

```go
jwk, err := did.NewSecp256k1JsonWebKeyVM(doc.Id, "", publicKeyHexOfKey1)
if err != nil {
    return err
}
kid, err := doc.AddVerificationMethod(jwk,
    []did.VerificationPurpose{did.PurposeAuthentication, did.PurposeAssertionMethod})
```

The JWK has exactly the members `kty`, `crv`, `alg`, `x` and `y`. CID 1.0 §2.2.3
says `alg` SHOULD be included; it is `ES256K` for secp256k1 (RFC 8812 §3.2) and
`ES256` for P-256 (RFC 7518 §3.1). This package requires it, and refuses other
members, so that a key has one document hash: code that stores only `crv`, `x`
and `y` rebuilds the published JWK with `did.PublicKeyJwk`. The refused members
include the `kid` that CID 1.0 §2.2.3 recommends. That shape, one `JsonWebKey`
method per key and one revocation per key are rules of this platform, not of the
standard.

Sign VC JOSE with that method pinned and the secp256k1 signer (`ES256K`).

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
to `#key-1`. Set the `Controller` of each, normally to the Sub-DID.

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
also wraps `ethereum.NotFound`. Without a deadline of `ctx` the reads of one call
end together after at most 30 seconds. The error text leaves out the path, the
query and the credentials of the client's URL, unless the node or the client
writes them into its own text. A Sub-DID whose root is deactivated has no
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

On this platform 2 is a location and 3 an activity. The enum in the registry contract's source names those
two the other way round, so grant an issuer its types by these constants, not by the contract's names.

---

## API Reference

### Core Functions

#### `NewDIDGenerator(options ...DIDOption) (*DIDGenerator, error)`

Creates a new DID generator instance with the provided configuration options.

#### `GenerateDID(ctx, didType, hash, metadata, options ...) (*DIDTxResult, error)`

Generates a new DID with an automatically generated key pair. Returns DID identifier, document, transaction, and secret (private key).

#### `GenerateDIDTX(ctx, didType, didPublicKeyHex, hash, metadata, options ...) (*DIDTxResult, error)`

Creates a transaction to register a DID from an existing public key. Use this when you already have a key pair. It needs an issuer signer and a DID signer, and the DID signer must be the signer of `didPublicKeyHex`.

#### `GenerateIssuerSignature(ctx, didType, didAddr, issuerAddr, options ...) (*issuer.Signature, error)`

Generates an issuer signature for a DID. Used in split issuer/DID owner flow. It needs a CapID (`WithCapID`), and `issuerAddr` must be the issuer signer's address.

#### `GenerateDIDCreateTransaction(ctx, didType, docHash, didAddr, issuerAddr, issuerSig, options ...) (*didcontract.Transaction, error)`

Generates a DID create transaction from issuer signature and document hash. It needs the CapID the signature was made over (`WithCapID`), and `didAddr` must be the DID signer's address.

---

## Security Best Practices

- **Store Private Keys Securely**: Use encrypted vaults, HSMs, or secure key management systems
- **Use Environment Variables**: Store sensitive configuration (RPC URLs, API keys) in environment variables
- **Never Commit Keys**: Never commit private keys or sensitive credentials to version control
- **Validate Metadata**: Always validate and sanitize metadata before submission
- **Use SyncEpoch and SyncNonce carefully**: Enable automatic synchronization only when you have a valid and accessible RPC URL. If RPC is invalid or unavailable, leave them off and pass `WithEpoch` and `WithNonce`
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

## Behaviour changes

What calls that worked in `didv2/v1.10.0` do differently; the release notes list what is new:

- `GenerateIssuerSignature`, `GenerateDIDCreateTransaction` and `GenerateSetDocumentHashTransaction` need a CapID, from `WithCapID` or from the generator's own config. Without one they are an error. Before, each call made its own and returned it to nobody, so the signature and the transaction carried different ids. `GenerateDID`, `GenerateDIDTX` and `GenerateUpdateCapability` make one when none is set.
- `GenerateIssuerSignature` and `issuer.GenerateIssueDIDSignature` refuse an issuer address that is not `issuerSigner.GetAddress()`. `GenerateDIDTX` and `GenerateDIDCreateTransaction` refuse a DID address that is not `DIDSigner.GetAddress()`. A custom DID signer whose `GetAddress` returns an empty string, a DID or the address as 32 bytes worked for creating a DID, and such an issuer signer worked in `GenerateIssuerSignature`; both are refused now: return `0x` and 40 hex digits.
- `GenerateDIDCreateTransaction` checks `didAddr` also without `WithSyncNonce`. An empty value or a full DID (`did:nda:0x...`) worked there and is refused now: pass the address.
- A type other than the four is an error in `GenerateDID`, `GenerateDIDTX`, `GenerateIssuerSignature`, `GenerateDIDCreateTransaction`, `issuer.BuildIssueDIDPayload`, `issuer.GenerateIssueDIDSignature` and `didcontract` `CreateDIDTx`.
- `DIDDocument.Validate` refuses `#key-1` beside `<did>#key-1`, and accepts a document whose method ids are written `#key-1` and referenced in either form. A service that runs `Validate` on documents from its clients accepts those documents from now on; if it stores methods by id, it has to put the document's DID in front of a relative id before it compares.
- `GenerateSetDocumentHashTransaction` with `WithSyncNonce` reads the nonce of the DID signer, which sends the transaction, not of `didAddr`.
- `didcontract.NewContract(nil)` is an error, not a panic. `NewContract` no longer writes defaults into the caller's `Config` (`GasLimit` stays 0 there), and a later change to that `Config` or its `GasPrice` does not reach the client.
- An option function runs once in `GenerateDID`, not twice, and the caller's options slice is not written.
- JSON of `did.KeyPair` has no `privateKey` member: store the key with `GetPrivateKeyHex`.
- `GenerateDID` and `GenerateDIDTX` build, validate and hash the document before the issuer signs, and `subdid.GenerateSubDID` before the root signs the consent, so a refused document costs no signature. Every call checks its arguments, and the address of a signer it needs, before it connects or reads the chain.
- With `WithSyncNonce`, a signer whose `GetAddress` is not an address is an error in every call that builds a transaction. Before, `GenerateSetDocumentHashByIssuerTransaction` read the nonce of `0x0…0` for an empty string or a DID; for the address written as 32 bytes it read the right one, and that is refused now too.
- An issuer signer that returns its address without `0x` gives the controller `did:nda:0x…`, not `did:nda:…`. The document hash changes with it.
- `didcontract` `GetCapabilityEpoch` refuses a `signerAddr` that is no address. An empty one was an error already; a DID or other text gave the epoch of `0x0…0` or of another address. The address written as 32 bytes gave the right epoch and is refused now too.
- `WithRPC`, `WithDIDChainID`, `WithDIDAddressSMC` and `WithDIDConfig` given to one call are used by it, so the nonce and the epoch come from the RPC of the call. Before, the call used the generator's own RPC, chain and registry. A `WithDIDConfig` without `DIDSMCAddr` or `ChainID`, a registry address that is not one, a chain id of 0 or less, and an empty RPC with `WithSyncNonce` or `WithSyncEpoch` are errors.
- `Validate` refuses a `WithMethod` that forms no DID (`"nda"`, `""`), and an extra method whose controller is not a DID (empty, a bare address, a DID URL such as `did:nda:0x…#key-1`), whose id is not a valid DID URL (a character a URL cannot hold, a `%` without two hex digits, a second `#`), whose `publicKeyHex` has the size of a private key, or whose `publicKeyMultibase` is malformed. Negative zero in metadata is an error, and so is a `json.RawMessage` there that is not UTF-8.
- `Validate` also refuses an empty `authentication` or `assertionMethod` list, and a `controller` that is empty or not a DID, on the document and on every method, revoked or not. An update of a published document that has one is refused until it is [repaired](#what-a-method-may-publish): scan the stored documents before you upgrade. A Sub-DID has no update: `VerifySubDID` answers an anchored one whose document `Validate` now refuses with `StatusInvalid` and reason `id_mismatch`, so issue it again.
- `RevokeVerificationMethod` and `RotateVerificationMethod` act on [every form of the key](#revoke-or-rotate-a-key); v1.10.0 changed the one method named. The verifiers of this SDK now refuse a revoked key from its `revoked` time on, whatever the reason, unless they name that reason as one they accept, so a rotation [ends what the old key signed](#revoke-or-rotate-a-key) for every verifier that does not. When one form is revoked, `RotateVerificationMethod` and `AddVerificationMethodPurposes` refuse the others.
- `AddVerificationMethod` refuses an id that a purpose list already names, unless you ask for that purpose.
- `GenerateSetDocumentHashTransaction` and `GenerateSetDocumentHashByIssuerTransaction` are deprecated: the registrar refuses their transactions for a document update.
- `RemoveVerificationMethodPurposes` refuses to take the last method out of a list. Grant the purpose to another method first.
- `DIDDocument` leaves a nil `verificationMethod`, `authentication` or `assertionMethod` out of its JSON; it wrote `null`, which the readers of this SDK refuse. `Hash` gives the value it gave. Decode a refreshed document into a new `DIDDocument`: a list the JSON leaves out does not clear one the variable holds.
- `DIDDocument.Context` is a `did.ContextList`, not a `[]string`. A `[]string` can still be assigned to it and it to a `[]string`; a struct of your own that you convert to or from `DIDDocument` needs a `did.ContextList` field to compile, and a type assertion or `reflect.DeepEqual` against `[]string` fails. An `@context` that is one string, or a list that holds objects, was an error and is read now. The entry of an object is its canonical JSON text: copied into a `[]string` it is written as a string, which makes another document. A service that stores or serves `@context` as strings, or whose readers accept only strings there, has to refuse an entry that starts with `{` before it stores or anchors the document. A string that starts with `{` is refused.
- Every operation on the methods or purposes of a document without `@context` gives it the `@context` of a new one, also when nothing else changes: `https://www.w3.org/ns/did/v1`, then `https://w3id.org/security/v1`, then `https://www.w3.org/ns/cid/v1` when the document holds a Multikey or JsonWebKey, or after `RevokeVerificationMethod` and `RotateVerificationMethod`. Before, `AddVerificationMethod` with a Multikey, `RevokeVerificationMethod` and `RotateVerificationMethod` wrote the last one alone, and `AddVerificationMethod` with a `publicKeyHex`, `AddVerificationMethodPurposes` and `RemoveVerificationMethodPurposes` left the document without one. The document hash changes with it. A service that compares the `@context` of an update with the stored one has to accept these.
- On a document that declares an `@context` without `https://w3id.org/security/v1`, an operation that writes `revoked` on a `publicKeyHex` method appends that context, which defines it: `RevokeVerificationMethod` and `RotateVerificationMethod` when they revoke such a method, and `AddVerificationMethod` when the method it is given has a `revoked` time. Adding a `publicKeyHex` method without one leaves the `@context` as it is. `https://www.w3.org/ns/cid/v1` is appended as before when a Multikey is added and by every `RevokeVerificationMethod` and `RotateVerificationMethod`, and also when a `JsonWebKey` is added. So the new `@context` is the old one, its entries in the same order and bytes, followed by neither, one or both of the two, in either order. The document hash changes with it. A service that compares the `@context` of an update with the stored one has to accept that. A document that `GenerateDID` or `GenerateDIDTX` made declares `https://w3id.org/security/v1` already and gets no other `@context` than before.
- `WithP256VerificationMethod` is deprecated: it is now called `WithP256Multikey`, and the old name does the same.
- `GenerateDID` with the P-256 option and a method of your own with the id `#key-2` wrote two methods with that id. The P-256 key now takes the next free number, `#key-3`: read its id from `res.Document`. Without a `#key-2` of yours it stays at `#key-2`.
- The revoked time of an extra method is written in UTC without the fraction of a second. A time given otherwise changes the document hash.
- A signature with a high s, or a DID signer's v of 27 or 28, is normalised, so the bytes differ for such a signer. `GenerateDIDCreateTransaction`, `GenerateSetDocumentHashTransaction` and `didcontract` `CreateDIDTx` refuse an issuer signature whose v is not 27 or 28 or whose s is high.
- A connect or a read of the chain without a deadline ends after at most 30 seconds, also in `didcontract` `HasRole` and `subdid` `VerifySubDID`; before, a node that accepts and stays silent held the caller for good. `NewDIDGenerator` on such a ws or wss node now returns after that time with no error, and every read at its own RPC, contract and chain fails from then on, as after any failed dial: make a new one. A ws reconnect without a deadline ends after 30 seconds too, not 10.
- The error text of a failed connect or read no longer shows the path, the query and the credentials of the RPC URL, or the body of an HTTP error response, and quotes and cuts what the node says (`JSON-RPC error 3: "execution reverted"`). `subdid` cuts the controller, method id, DID and chain code it quotes over 256 bytes, and names the chain id read (`chain id:`). An RPC URL with a scheme the client does not know is refused without naming it. The causes in the chain are the same.
- A `GenerateDIDTX` call that nothing in this list names gives the same document, hash and transaction as v1.10.0, without an extra method and with a secp256k1 one.

## Notes

- **SDK does not submit transactions**: The SDK only creates raw transactions (`TxHex`). You must submit them to the blockchain using:
  - Web3 client (`eth_sendRawTransaction`); `TxHex` is hex without `0x`, so add `0x` for this call
  - Custom API Backend
  - Blockchain explorer API

- **Transaction lifecycle**: The SDK does not manage transaction status (success/failure) on the blockchain. You need to track this separately.

- **Key pair generation**: In Model 2 (split flow), Wallet/App must generate the key pair first before calling Backend to get issuer signature.

- **SyncEpoch and SyncNonce require valid RPC**: 
  - `WithSyncEpoch(true)` and `WithSyncNonce(true)` require a valid, accessible RPC URL
  - If RPC is invalid or unavailable, these operations will fail
  - **Solution**: leave both off and pass `WithEpoch` and `WithNonce`
