# VC Anchor

`vcanchor` helps applications build their own Merkle tree for VC hashes, keep it, and
issue receipts that prove one VC hash belongs to an anchored root.

The anchoring call itself is not in here. Handing a root to the anchoring service is an
internal-service concern, so the application makes that call with its own client and
reports the resulting transaction back through `MarkAnchored`. Everything this package
does — building trees, storing them, generating receipts, verifying them — is local and
needs no network.

The package intentionally hides the Merkle details from integrators. The hash
scheme is fixed:

```text
keccak256-sorted-pairs-no-leaf-hash-v1
```

Rules:

- each leaf is the raw 32-byte `vc_hash`
- leaf hashing is disabled
- parent nodes are `keccak256(sort(left, right))`
- odd rightmost nodes are paired with themselves
- receipts contain sibling hashes as `0x`-prefixed 32-byte hex strings

## Flow

```text
application creates VC
-> application computes vc_hash
-> SDK builds Merkle batch
-> application submits {root, leaf_count} to the anchoring service (its own client)
-> the service anchors root on-chain asynchronously
-> application polls its own call, then reports tx_hash via MarkAnchored
-> SDK generates receipt for each VC hash
-> holder keeps VC + receipt
-> verifier asks the chain about the root, then checks the receipt locally
```

Compute every hash from the credential the issuer signed, and never anchor one
that someone hands in. Leaves go into the tree unhashed, so whoever chooses a leaf can
choose `keccak256(a, b)`, and `a` then verifies as anchored by this issuer, one step
below that leaf.

## Recommended usage

Production integrations should use `Manager` with a persistent `Store`. This
prevents the common failure where the application builds a root in memory,
submits it, then loses the ordered leaf list before it can issue receipts.

```go
// Implement vcanchor.Store in your application using your database or object
// storage. The SDK intentionally does not ship a storage backend.
store := yourapp.NewVCAnchorStore(db)
manager := vcanchor.NewManager(store)

batch, err := manager.CreateBatch(ctx, vcanchor.BatchInput{
	IssuerDID:      "did:pila:testnet:0xissuer",
	ExternalTreeID: "app-tree-001",
	VCHashes:       hashes,
})
if err != nil {
	panic(err)
}

// Hand the root to the anchoring service with your own client. The submission is
// {root, leaf_count}; the issuer comes from the credential you authenticate
// with. Anchoring is asynchronous, so the first answer is "pending" with an
// empty tx_hash.
txHash, err := yourapp.AnchorRoot(ctx, batch.Root, batch.LeafCount)
if err != nil {
	panic(err)
}
if txHash == "" {
	// not anchored yet — poll your own call again later
	return
}

// Reporting the transaction is what unlocks receipts. Only pass a hash the
// service reported as anchored: a hash from a broadcast whose confirmation
// failed would produce receipts pointing at a transaction that anchored nothing.
if err := manager.MarkAnchored(ctx, batch.IssuerDID, batch.ExternalTreeID, txHash); err != nil {
	panic(err)
}

receipt, err := manager.GenerateReceipt(ctx, batch.IssuerDID, batch.ExternalTreeID, hashes[0])
if err != nil {
	panic(err)
}
```

`MarkAnchored` takes 32 bytes of hex, with or without `0x`, and stores `0x` and lower
case. The same hash again is fine and writes nothing. Another one is
`ErrAlreadyAnchored`, since a batch keeps one transaction:

- The service can anchor one root on several chains, each in its own transaction.
  Report the one it gives as `tx_hash`. Keep the others in the application, and set
  `Receipt.TxHash` for a verifier of that chain. A receipt does not name its chain,
  so tell the verifier which one it is for.
- A wrong hash is corrected in your own store; a second `MarkAnchored` does not
  replace it.

The manager can also validate local storage at startup or on a schedule:

```go
err := manager.ValidateStoredBatch(ctx, "did:pila:testnet:0xissuer", "app-tree-001")
```

## Low-level usage

```go
package main

import (
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/vcanchor"
)

func main() {
	hashes := []string{
		"0x0000000000000000000000000000000000000000000000000000000000000001",
		"0x0000000000000000000000000000000000000000000000000000000000000002",
	}

	batch, err := vcanchor.BuildBatch(vcanchor.BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-001",
		VCHashes:       hashes,
	})
	if err != nil {
		panic(err)
	}

	// Send this payload to the anchoring service with your own client: the root and the
	// number of leaves it commits to, and nothing else.
	fmt.Println(batch.Root, batch.LeafCount)

	// Use the tx_hash returned by the service after root anchoring: 32 bytes of
	// hex, or "" while there is none.
	txHash := "0x00000000000000000000000000000000000000000000000000000000000000aa"
	receipt, err := batch.Receipt(hashes[0], txHash)
	if err != nil {
		panic(err)
	}

	// A verifier computes vcHash from the credential in front of it, confirms the
	// root on chain and has the leaf count from the issuer; see "Receipt" below.
	// This issuing-side example happens to know all three.
	vcHash, anchoredRoot, anchoredLeafCount := hashes[0], batch.Root, batch.LeafCount

	verified, err := vcanchor.VerifyReceiptForVC(vcHash, *receipt, anchoredRoot, anchoredLeafCount)
	if err != nil {
		panic(err)
	}
	fmt.Println(verified)
}
```

## Receipt

```json
{
  "issuer_did": "did:pila:testnet:0xissuer",
  "external_tree_id": "app-tree-001",
  "vc_hash": "0x...",
  "leaf_index": 0,
  "leaf_count": 4,
  "root": "0x...",
  "proof": ["0x..."],
  "tx_hash": "0x...",
  "hash_scheme": "keccak256-sorted-pairs-no-leaf-hash-v1"
}
```

`VerifyReceiptForVC` checks that the receipt is about your credential, that
`vc_hash + proof` folds to the **anchored** root, and that the proof has exactly `ceil(log2(leaf_count))` siblings. The length check is
not cosmetic: this scheme feeds leaves into the tree unhashed, so an internal node is
indistinguishable from a leaf to the fold, and an internal node recomputed from any
published receipt would otherwise verify as a VC hash.

The receipt is the thing under test, so the other three arguments come from
elsewhere:

- `vcHash`: compute it from the credential being verified. A receipt of another
  credential is then `false`. For a credential anchored by v1.15.1 or earlier, when
  `cred.Hash()` gives `false`, try `vc.LegacyHash(cred)`: some of those hashes changed. Two
  credentials that differ only in what those releases left unsigned share it.
- `anchoredRoot`: a root you have confirmed on chain. A forger builds a tree over their
  own leaves, and every receipt cut from it agrees with itself, so `receipt.Root`
  alone proves nothing. Ask `vccontract`'s `IsRootAnchored` with `receipt.TxHash`, the
  issuer address taken from the credential, and `receipt.Root`. Once that is true,
  `receipt.Root` is the anchored root.
- `anchoredLeafCount`: the count the issuer submitted with that root. The chain does not
  record it, and the service gives it only to the issuer, so any other verifier gets
  it from the issuer, not from the holder. A sender who may choose it picks the count
  that fits a proof taken from higher up the tree, or one that goes below a leaf.

Without the leaf count, use `vccontract`'s `VerifyVCHashByTx` with your own hash as
`Leaf`; its README says what that leaves open.

The receipt's own `root` and `leaf_count` are compared against the anchored ones and
a mismatch is `false`. A `true` says nothing about `issuer_did`, `external_tree_id`,
`leaf_index` and `tx_hash`: they are the sender's word.

`VerifyReceiptLocal` is deprecated. It leaves out the first check, so its `true` does not
say which credential the receipt belongs to.

Anchoring is asynchronous on the service side: submitting a root records it and
answers `pending`, and the transaction hash only appears once it is on chain. Poll
with whatever read call your service exposes, and call `MarkAnchored` when it reports
the root anchored. Until then `GenerateReceipt` refuses to issue anything, which is
the behaviour you want — a receipt naming no transaction proves nothing.

The service identifies a tree by what it commits to — `issuer_did`, `root` and
`leaf_count` — so no batch identifier is sent, and `issuer_did` is taken from the
credential you authenticate with rather than from the body. The submission is therefore
`{root, leaf_count}` and nothing more: `external_tree_id`, `hash_scheme` and
`leaves_digest` stay local, and the service reserves those field numbers permanently.
`external_tree_id` is an SDK-local key: it names the batch in your `Store` and appears
on receipts, and never goes on the wire.
Two batches of the same issuer with identical leaves are therefore the same tree to the
service, anchored once, no matter what you called them locally.

Local verification stops there, and it is all this package does. It makes no
network calls at all; applications that need server-side verification should use their
own client against the anchoring service.

## Storage responsibility

For external-managed anchoring, the service does not store all leaves. The
integrating application must preserve enough data to regenerate receipts:

- `ordered_vc_hashes`
- `vc_hash -> leaf_index` can be derived from the ordered list
- `root`
- `leaf_count`
- `hash_scheme`
- `leaves_digest`
- `tx_hash` after anchoring

Implement `Store` on top of your own database or object storage; the godoc of its
methods says what each returns on a miss, a retry and a conflict. `MarkAnchored` has to
refuse another transaction itself, in one atomic step, because `Manager` reads before
it writes. A store that returns a batch of another issuer or tree makes `Manager` fail
with an error that is not `ErrBatchNotFound`. Do not hard
delete anchored batches unless every holder already has a receipt and your
retention policy accepts that trade-off. The SDK does not provide memory or file
stores because those choices are application-specific persistence concerns.

## Behaviour changes

- `MarkAnchored` refuses a value that is not a transaction hash, the zero hash
  included, and stores one form. A placeholder such as `"0xtx"` in a test has to become
  32 bytes of hex.
- `MarkAnchored` with another hash than the one stored is `ErrAlreadyAnchored`; it
  used to replace it.
- `Batch.Receipt` refuses a value that is neither empty nor a transaction hash, and
  writes the same form.
- `GenerateReceipt` refuses a batch whose stored `tx_hash` is not a transaction hash,
  which the old `MarkAnchored` accepted. `ValidateStoredBatch` reports such a batch;
  correct it in your own store, since `MarkAnchored` does not replace it.
- `Store.MarkAnchored` has a new duty: to refuse another transaction with
  `ErrAlreadyAnchored`, in one atomic step. A store that overwrites still compiles, and
  two calls at once can still lose the first transaction.
- `Manager` refuses a batch of another issuer or tree than the one it asked the store
  for. The two are compared as strings, so a store that finds a DID in another letter
  case is refused too: ask with the spelling the batch was created with.
