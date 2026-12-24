package vcanchor

import (
	"context"
	"errors"
)

var (
	ErrBatchNotFound = errors.New("vcanchor: batch not found")
	ErrBatchConflict = errors.New("vcanchor: batch already exists with different content")
	// ErrAlreadyAnchored is returned when a batch that has a transaction is marked
	// with another one. A batch keeps one: replacing it would lose the first
	// without a word.
	ErrAlreadyAnchored = errors.New("vcanchor: batch is already marked with another transaction")
)

// Store keeps batches in the application's own database. The key of a batch is
// the pair (issuerDID, externalTreeID), compared as strings.
type Store interface {
	// SaveBatch stores a new batch. When the key exists it changes nothing, TxHash
	// included, since CreateBatch always sends an empty one: it returns nil if
	// SameBatchContent holds for the two, so that a retry succeeds, and
	// ErrBatchConflict if not.
	SaveBatch(ctx context.Context, batch StoredBatch) error
	// GetBatch returns the batch stored under exactly this key, and
	// ErrBatchNotFound when there is none.
	GetBatch(ctx context.Context, issuerDID, externalTreeID string) (*StoredBatch, error)
	// MarkAnchored records txHash, which Manager gives as 0x and 64 lower-case hex
	// digits. It returns ErrBatchNotFound when there is no such batch, nil without
	// a change when the batch has the same hash, and ErrAlreadyAnchored when it has
	// another. The check and the write are one atomic step here, because Manager
	// reads before it writes, so of two calls at once both can reach the store.
	// In SQL:
	//
	//	UPDATE batches SET tx_hash = $1
	//	WHERE issuer_did = $2 AND external_tree_id = $3 AND tx_hash = ''
	//
	// When no row changed, read the row to choose between the three answers.
	MarkAnchored(ctx context.Context, issuerDID, externalTreeID, txHash string) error
}

// SameBatchContent reports whether two stored batches describe the same tree. A
// Store uses it in SaveBatch to tell a retry of the same batch (return nil) from a
// genuine collision on the same key (return ErrBatchConflict).
func SameBatchContent(a, b StoredBatch) bool {
	return a.IssuerDID == b.IssuerDID &&
		a.ExternalTreeID == b.ExternalTreeID &&
		a.Root == b.Root &&
		a.LeafCount == b.LeafCount &&
		a.HashScheme == b.HashScheme &&
		a.LeavesDigest == b.LeavesDigest
}
