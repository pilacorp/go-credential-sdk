package vcanchor

import (
	"context"
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

type Manager struct {
	store Store
}

// NewManager wires a Manager to the application's Store. Anchoring itself is not the
// SDK's job: this package builds trees, keeps them, and proves membership, while the
// call that hands a root to Authen Service belongs to the application.
func NewManager(store Store) *Manager {
	return &Manager{store: store}
}

func (m *Manager) CreateBatch(ctx context.Context, input BatchInput) (*Batch, error) {
	if m == nil || m.store == nil {
		return nil, fmt.Errorf("store is required")
	}

	batch, err := BuildBatch(input)
	if err != nil {
		return nil, err
	}

	stored, err := batchToStoredBatch(batch)
	if err != nil {
		return nil, err
	}
	if err := m.store.SaveBatch(ctx, *stored); err != nil {
		return nil, err
	}

	return batch, nil
}

// getBatch reads a batch through the application's Store. Store is an extension point
// the SDK does not control, so a (nil, nil) return — a miss reported as success — has
// to become an error here rather than a nil dereference deeper in. A batch of
// another key is an error too, and not ErrBatchNotFound: the store is broken, and a
// caller that took it for a miss would create the batch again.
func (m *Manager) getBatch(ctx context.Context, issuerDID, externalTreeID string) (*StoredBatch, error) {
	stored, err := m.store.GetBatch(ctx, issuerDID, externalTreeID)
	if err != nil {
		return nil, err
	}
	if stored == nil {
		return nil, fmt.Errorf("vcanchor: store returned no batch for %q of %q: %w",
			errtext.Clip(externalTreeID), errtext.Clip(issuerDID), ErrBatchNotFound)
	}
	if stored.IssuerDID != issuerDID || stored.ExternalTreeID != externalTreeID {
		return nil, fmt.Errorf("vcanchor: asked for batch %q of %q, the store returned %q of %q",
			errtext.Clip(externalTreeID), errtext.Clip(issuerDID),
			errtext.Clip(stored.ExternalTreeID), errtext.Clip(stored.IssuerDID))
	}

	return stored, nil
}

// MarkAnchored records the transaction that anchored this batch's root, which is what
// unlocks GenerateReceipt. Call it with the tx hash Authen Service reports once the
// root is on chain — not with a hash from a broadcast whose confirmation failed, or
// the receipts will point at a transaction that anchored nothing.
//
// txHash is 32 bytes of hex, with or without 0x, and is stored as 0x and lower
// case. The same hash again returns nil and writes nothing. Another one is
// ErrAlreadyAnchored, whatever is stored: a wrong hash is corrected in the
// application's own store. A root anchored on several chains has a transaction on
// each; a batch keeps one, so keep the others in the application and set
// Receipt.TxHash for a verifier of that chain.
func (m *Manager) MarkAnchored(ctx context.Context, issuerDID, externalTreeID, txHash string) error {
	if m == nil || m.store == nil {
		return fmt.Errorf("store is required")
	}
	txHash, err := normalizeTxHash(txHash)
	if err != nil {
		return err
	}

	// Read first: marking a batch the Store does not have would create a placement for
	// leaves nobody can produce.
	stored, err := m.getBatch(ctx, issuerDID, externalTreeID)
	if err != nil {
		return err
	}

	if stored.TxHash != "" {
		if current, _, err := normalizeHash32(stored.TxHash); err == nil && current == txHash {
			return nil
		}

		return fmt.Errorf("%w: it has %q, not %q; keep the transaction of another chain in the application and set Receipt.TxHash",
			ErrAlreadyAnchored, errtext.Clip(stored.TxHash), txHash)
	}

	return m.store.MarkAnchored(ctx, issuerDID, externalTreeID, txHash)
}

func (m *Manager) GenerateReceipt(ctx context.Context, issuerDID, externalTreeID, vcHash string) (*Receipt, error) {
	if m == nil || m.store == nil {
		return nil, fmt.Errorf("store is required")
	}

	stored, err := m.getBatch(ctx, issuerDID, externalTreeID)
	if err != nil {
		return nil, err
	}
	if stored.TxHash == "" {
		return nil, fmt.Errorf("batch %q is not anchored", errtext.Clip(externalTreeID))
	}

	// TODO: proof generation rebuilds the batch from ordered hashes; for
	// multi-million-leaf trees, replace this with persisted tree levels.
	batch, err := BuildBatch(BatchInput{
		IssuerDID:      stored.IssuerDID,
		ExternalTreeID: stored.ExternalTreeID,
		VCHashes:       stored.OrderedVCHashes,
	})
	if err != nil {
		return nil, err
	}
	if err := ensureBatchMatchesStored(batch, *stored); err != nil {
		return nil, err
	}

	return batch.Receipt(vcHash, stored.TxHash)
}

// ValidateStoredBatch checks that the stored hash list still gives the stored root,
// leaf count, scheme and digest, and that the stored transaction, if there is one,
// is a hash: GenerateReceipt refuses any other. It does not ask the chain.
func (m *Manager) ValidateStoredBatch(ctx context.Context, issuerDID, externalTreeID string) error {
	if m == nil || m.store == nil {
		return fmt.Errorf("store is required")
	}

	stored, err := m.getBatch(ctx, issuerDID, externalTreeID)
	if err != nil {
		return err
	}

	return validateStoredBatch(*stored)
}

// validateStoredBatch rebuilds the tree from the stored hash list and checks it still
// produces the four fields the store claims, catching a store that dropped, reordered
// or rewrote leaves. A transaction that is not a hash was stored before MarkAnchored
// refused one.
func validateStoredBatch(stored StoredBatch) error {
	batch, err := BuildBatch(BatchInput{
		IssuerDID:      stored.IssuerDID,
		ExternalTreeID: stored.ExternalTreeID,
		VCHashes:       stored.OrderedVCHashes,
	})
	if err != nil {
		return err
	}
	if stored.TxHash != "" {
		if _, err := normalizeTxHash(stored.TxHash); err != nil {
			return fmt.Errorf("stored batch: %w", err)
		}
	}

	return ensureBatchMatchesStored(batch, stored)
}

func ensureBatchMatchesStored(batch *Batch, stored StoredBatch) error {
	if batch.Root != stored.Root {
		return fmt.Errorf("stored batch root mismatch: got %s want %q", batch.Root, errtext.Clip(stored.Root))
	}
	if batch.LeafCount != stored.LeafCount {
		return fmt.Errorf("stored batch leaf_count mismatch: got %d want %d", batch.LeafCount, stored.LeafCount)
	}
	if batch.HashScheme != stored.HashScheme {
		return fmt.Errorf("stored batch hash_scheme mismatch: got %s want %q", batch.HashScheme, errtext.Clip(stored.HashScheme))
	}
	if batch.LeavesDigest != stored.LeavesDigest {
		return fmt.Errorf("stored batch leaves_digest mismatch: got %s want %q", batch.LeavesDigest, errtext.Clip(stored.LeavesDigest))
	}

	return nil
}
