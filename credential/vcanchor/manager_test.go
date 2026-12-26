package vcanchor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// testTxHash stands for the transaction Authen Service reports.
const testTxHash = "0x00000000000000000000000000000000000000000000000000000000000000aa"

func TestManagerPersistsBatchAndGeneratesReceiptFromStore(t *testing.T) {
	ctx := context.Background()
	store := newTestStore()
	manager := NewManager(store)

	hashes := []string{
		"0x0000000000000000000000000000000000000000000000000000000000000001",
		"0x0000000000000000000000000000000000000000000000000000000000000002",
		"0x0000000000000000000000000000000000000000000000000000000000000003",
	}

	batch, err := manager.CreateBatch(ctx, BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-001",
		VCHashes:       hashes,
	})
	if err != nil {
		t.Fatalf("CreateBatch returned error: %v", err)
	}

	if err := manager.ValidateStoredBatch(ctx, batch.IssuerDID, batch.ExternalTreeID); err != nil {
		t.Fatalf("ValidateStoredBatch returned error: %v", err)
	}

	// The application anchors the root through its own call to Authen Service and
	// reports the transaction back here; the SDK never makes that call itself.
	if err := manager.MarkAnchored(ctx, batch.IssuerDID, batch.ExternalTreeID, testTxHash); err != nil {
		t.Fatalf("MarkAnchored returned error: %v", err)
	}

	if err := manager.ValidateStoredBatch(ctx, batch.IssuerDID, batch.ExternalTreeID); err != nil {
		t.Fatalf("ValidateStoredBatch of an anchored batch: %v", err)
	}

	receipt, err := manager.GenerateReceipt(ctx, batch.IssuerDID, batch.ExternalTreeID, hashes[1])
	if err != nil {
		t.Fatalf("GenerateReceipt returned error: %v", err)
	}
	if receipt.TxHash != testTxHash {
		t.Fatalf("receipt should use anchored tx hash, got %s", receipt.TxHash)
	}

	verified, err := VerifyReceiptLocal(*receipt, batch.Root, len(hashes))
	if err != nil {
		t.Fatalf("VerifyReceiptLocal returned error: %v", err)
	}
	if !verified {
		t.Fatal("receipt generated from store should verify")
	}
}

func TestStoreRejectsSameTreeWithDifferentDigest(t *testing.T) {
	ctx := context.Background()
	store := newTestStore()

	first, err := batchToStoredBatch(mustBuildBatch(t, "app-tree-001", []string{
		"0x0000000000000000000000000000000000000000000000000000000000000001",
	}))
	if err != nil {
		t.Fatalf("batchToStoredBatch returned error: %v", err)
	}
	second, err := batchToStoredBatch(mustBuildBatch(t, "app-tree-001", []string{
		"0x0000000000000000000000000000000000000000000000000000000000000002",
	}))
	if err != nil {
		t.Fatalf("batchToStoredBatch returned error: %v", err)
	}

	if err := store.SaveBatch(ctx, *first); err != nil {
		t.Fatalf("SaveBatch returned error: %v", err)
	}
	if err := store.SaveBatch(ctx, *second); err == nil {
		t.Fatal("expected conflicting batch error")
	}
}

func TestStoreContractRoundTrip(t *testing.T) {
	ctx := context.Background()
	store := newTestStore()

	batch := mustBuildBatch(t, "app-tree-001", []string{
		"0x0000000000000000000000000000000000000000000000000000000000000001",
		"0x0000000000000000000000000000000000000000000000000000000000000002",
	})
	stored, err := batchToStoredBatch(batch)
	if err != nil {
		t.Fatalf("batchToStoredBatch returned error: %v", err)
	}

	if err := store.SaveBatch(ctx, *stored); err != nil {
		t.Fatalf("SaveBatch returned error: %v", err)
	}
	if err := store.MarkAnchored(ctx, batch.IssuerDID, batch.ExternalTreeID, testTxHash); err != nil {
		t.Fatalf("MarkAnchored returned error: %v", err)
	}

	loaded, err := store.GetBatch(ctx, batch.IssuerDID, batch.ExternalTreeID)
	if err != nil {
		t.Fatalf("GetBatch returned error: %v", err)
	}
	if loaded.Root != batch.Root {
		t.Fatalf("loaded root mismatch: got %s want %s", loaded.Root, batch.Root)
	}
	if loaded.TxHash != testTxHash {
		t.Fatalf("loaded tx hash mismatch: got %s", loaded.TxHash)
	}
}

func mustBuildBatch(t *testing.T, externalTreeID string, hashes []string) *Batch {
	t.Helper()

	batch, err := BuildBatch(BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: externalTreeID,
		VCHashes:       hashes,
	})
	if err != nil {
		t.Fatalf("BuildBatch returned error: %v", err)
	}

	return batch
}

type testStore struct {
	batches   map[string]StoredBatch
	getCalls  int
	markCalls int
}

func newTestStore() *testStore {
	return &testStore{batches: make(map[string]StoredBatch)}
}

func (s *testStore) SaveBatch(ctx context.Context, batch StoredBatch) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	now := time.Now().Unix()
	if batch.CreatedAtUnix == 0 {
		batch.CreatedAtUnix = now
	}
	batch.LastModifiedUnix = now
	if batch.Status == "" {
		batch.Status = "created"
	}

	key := batch.IssuerDID + "\x00" + batch.ExternalTreeID
	if existing, ok := s.batches[key]; ok {
		if !SameBatchContent(existing, batch) {
			return ErrBatchConflict
		}
		return nil
	}

	s.batches[key] = cloneTestStoredBatch(batch)
	return nil
}

func cloneTestStoredBatch(batch StoredBatch) StoredBatch {
	batch.OrderedVCHashes = append([]string(nil), batch.OrderedVCHashes...)
	return batch
}

func (s *testStore) MarkAnchored(ctx context.Context, issuerDID, externalTreeID, txHash string) error {
	s.markCalls++
	if err := ctx.Err(); err != nil {
		return err
	}
	if txHash == "" {
		return fmt.Errorf("tx_hash is required")
	}

	key := issuerDID + "\x00" + externalTreeID
	batch, ok := s.batches[key]
	if !ok {
		return ErrBatchNotFound
	}
	if batch.TxHash == txHash {
		return nil
	}
	if batch.TxHash != "" {
		return ErrAlreadyAnchored
	}

	now := time.Now().Unix()
	batch.TxHash = txHash
	batch.Status = "anchored"
	batch.AnchoredAtUnix = now
	batch.LastModifiedUnix = now
	s.batches[key] = batch

	return nil
}

func (s *testStore) GetBatch(ctx context.Context, issuerDID, externalTreeID string) (*StoredBatch, error) {
	s.getCalls++
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	batch, ok := s.batches[issuerDID+"\x00"+externalTreeID]
	if !ok {
		return nil, ErrBatchNotFound
	}

	cloned := cloneTestStoredBatch(batch)
	return &cloned, nil
}

// Receipts must not exist before the root is on chain, and MarkAnchored is the only
// thing that opens that door.
func TestGenerateReceiptRequiresMarkAnchored(t *testing.T) {
	ctx := context.Background()
	store := newTestStore()
	manager := NewManager(store)

	hashes := []string{
		"0x0000000000000000000000000000000000000000000000000000000000000001",
		"0x0000000000000000000000000000000000000000000000000000000000000002",
	}

	batch, err := manager.CreateBatch(ctx, BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-unanchored",
		VCHashes:       hashes,
	})
	if err != nil {
		t.Fatalf("CreateBatch returned error: %v", err)
	}

	if _, err := manager.GenerateReceipt(ctx, batch.IssuerDID, batch.ExternalTreeID, hashes[0]); err == nil {
		t.Fatal("an unanchored batch must not produce a receipt")
	}

	// An empty hash is not an anchoring: taking it would unlock receipts pointing at
	// no transaction at all.
	if err := manager.MarkAnchored(ctx, batch.IssuerDID, batch.ExternalTreeID, ""); err == nil {
		t.Fatal("MarkAnchored must reject an empty tx hash")
	}

	if err := manager.MarkAnchored(ctx, batch.IssuerDID, batch.ExternalTreeID, testTxHash); err != nil {
		t.Fatalf("MarkAnchored returned error: %v", err)
	}

	receipt, err := manager.GenerateReceipt(ctx, batch.IssuerDID, batch.ExternalTreeID, hashes[0])
	if err != nil {
		t.Fatalf("GenerateReceipt returned error: %v", err)
	}
	if receipt.TxHash != testTxHash {
		t.Fatalf("receipt tx hash = %q", receipt.TxHash)
	}
}

// oneBatch is a manager over a fresh store holding one batch of two leaves.
func oneBatch(t *testing.T) (*Manager, *testStore, *Batch) {
	t.Helper()

	store := newTestStore()
	manager := NewManager(store)
	batch, err := manager.CreateBatch(context.Background(), BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-001",
		VCHashes:       []string{fmt.Sprintf("0x%064x", 1), fmt.Sprintf("0x%064x", 2)},
	})
	if err != nil {
		t.Fatalf("CreateBatch returned error: %v", err)
	}

	return manager, store, batch
}

// badTxHashes name no transaction, so a receipt carrying one proves nothing.
var badTxHashes = map[string]string{
	"a placeholder":           "0xtx",
	"31 bytes":                "0x" + strings.Repeat("ab", 31),
	"64 characters, not hex":  "0x" + strings.Repeat("zz", 32),
	"the zero hash":           "0x" + strings.Repeat("0", 64),
	"the zero hash, no 0x":    strings.Repeat("0", 64),
	"two hashes in one value": "0x" + strings.Repeat("ab", 64),
}

func TestMarkAnchoredRefusesWhatIsNotATxHash(t *testing.T) {
	for name, txHash := range badTxHashes {
		t.Run(name, func(t *testing.T) {
			manager, store, batch := oneBatch(t)
			if err := manager.MarkAnchored(context.Background(), batch.IssuerDID, batch.ExternalTreeID, txHash); err == nil {
				t.Error("accepted")
			}
			if store.markCalls != 0 {
				t.Error("the store was asked to write it")
			}
		})
	}
}

func TestMarkAnchoredWritesOneFormOnce(t *testing.T) {
	ctx := context.Background()
	manager, store, batch := oneBatch(t)

	want := "0x" + strings.Repeat("ab", 32)
	for _, txHash := range []string{strings.Repeat("AB", 32), want, "0x" + strings.Repeat("AB", 32)} {
		if err := manager.MarkAnchored(ctx, batch.IssuerDID, batch.ExternalTreeID, txHash); err != nil {
			t.Fatalf("MarkAnchored(%q): %v", txHash, err)
		}
	}
	if store.markCalls != 1 {
		t.Errorf("the store wrote %d times, want 1", store.markCalls)
	}

	stored, err := store.GetBatch(ctx, batch.IssuerDID, batch.ExternalTreeID)
	if err != nil {
		t.Fatalf("GetBatch: %v", err)
	}
	if stored.TxHash != want {
		t.Errorf("stored tx hash = %q, want %q", stored.TxHash, want)
	}

	// An application's store can hold another form, written before there was one.
	manager, store, batch = oneBatch(t)
	if err := store.MarkAnchored(ctx, batch.IssuerDID, batch.ExternalTreeID, strings.Repeat("AB", 32)); err != nil {
		t.Fatalf("store.MarkAnchored: %v", err)
	}
	store.markCalls = 0
	if err := manager.MarkAnchored(ctx, batch.IssuerDID, batch.ExternalTreeID, want); err != nil || store.markCalls != 0 {
		t.Errorf("the same hash in another form: %v after %d writes, want nil after none", err, store.markCalls)
	}
}

// A batch keeps one transaction. Replacing it would lose the first without a word,
// and a stored value that is no hash is somebody's data, not ours to overwrite.
func TestMarkAnchoredKeepsTheFirstTransaction(t *testing.T) {
	ctx := context.Background()
	for name, first := range map[string]string{
		"another hash":                   "0x" + strings.Repeat("cd", 32),
		"a stored value that is no hash": "0xtx",
	} {
		t.Run(name, func(t *testing.T) {
			manager, store, batch := oneBatch(t)
			if err := store.MarkAnchored(ctx, batch.IssuerDID, batch.ExternalTreeID, first); err != nil {
				t.Fatalf("store.MarkAnchored: %v", err)
			}
			store.markCalls = 0

			err := manager.MarkAnchored(ctx, batch.IssuerDID, batch.ExternalTreeID, testTxHash)
			if !errors.Is(err, ErrAlreadyAnchored) {
				t.Errorf("err = %v, want ErrAlreadyAnchored", err)
			}
			stored, err := store.GetBatch(ctx, batch.IssuerDID, batch.ExternalTreeID)
			if err != nil {
				t.Fatalf("GetBatch: %v", err)
			}
			if stored.TxHash != first || store.markCalls != 0 {
				t.Errorf("stored tx hash = %q after %d writes, want %q after none", stored.TxHash, store.markCalls, first)
			}
		})
	}
}

// racingStore is marked by another process between Manager's read and its write.
type racingStore struct{ *testStore }

func (racingStore) MarkAnchored(context.Context, string, string, string) error {
	return ErrAlreadyAnchored
}

func TestMarkAnchoredReportsTheRefusalOfTheStore(t *testing.T) {
	_, store, batch := oneBatch(t)

	err := NewManager(racingStore{store}).MarkAnchored(context.Background(), batch.IssuerDID, batch.ExternalTreeID, testTxHash)
	if !errors.Is(err, ErrAlreadyAnchored) {
		t.Errorf("err = %v, want ErrAlreadyAnchored", err)
	}
}

// wrongBatchStore answers every read with the same batch, whoever asks.
type wrongBatchStore struct {
	*testStore
	answer StoredBatch
}

func (s wrongBatchStore) GetBatch(context.Context, string, string) (*StoredBatch, error) {
	return &s.answer, nil
}

// A store that answers with another batch is broken. Going on would mark or prove
// a tree nobody asked about, and calling it a miss would send the caller to create
// the batch again.
func TestManagerRefusesTheBatchOfAnotherKey(t *testing.T) {
	ctx := context.Background()
	_, _, batch := oneBatch(t)
	stored, err := batchToStoredBatch(batch)
	if err != nil {
		t.Fatalf("batchToStoredBatch: %v", err)
	}
	stored.TxHash = testTxHash

	for name, key := range map[string][2]string{
		"another issuer": {"did:pila:testnet:0xother", batch.ExternalTreeID},
		"another tree":   {batch.IssuerDID, "app-tree-002"},
	} {
		t.Run(name, func(t *testing.T) {
			store := newTestStore()
			manager := NewManager(wrongBatchStore{testStore: store, answer: *stored})
			_, receiptErr := manager.GenerateReceipt(ctx, key[0], key[1], stored.OrderedVCHashes[0])
			for call, err := range map[string]error{
				"MarkAnchored":        manager.MarkAnchored(ctx, key[0], key[1], testTxHash),
				"GenerateReceipt":     receiptErr,
				"ValidateStoredBatch": manager.ValidateStoredBatch(ctx, key[0], key[1]),
			} {
				if err == nil || errors.Is(err, ErrBatchNotFound) {
					t.Errorf("%s: err = %v, want an error that is not ErrBatchNotFound", call, err)
				}
			}
			if store.markCalls != 0 {
				t.Error("the store was asked to write")
			}
		})
	}
}

func TestManagerErrorsCutLongValues(t *testing.T) {
	ctx := context.Background()
	long := strings.Repeat("z", 1<<20)
	manager, store, batch := oneBatch(t)
	key := batch.IssuerDID + "\x00" + batch.ExternalTreeID
	good := store.batches[key]

	corrupt := func(change func(*StoredBatch)) func() error {
		return func() error {
			changed := good
			change(&changed)
			store.batches[key] = changed

			return manager.ValidateStoredBatch(ctx, batch.IssuerDID, batch.ExternalTreeID)
		}
	}
	calls := map[string]func() error{
		"root":                          corrupt(func(s *StoredBatch) { s.Root = long }),
		"hash_scheme":                   corrupt(func(s *StoredBatch) { s.HashScheme = long }),
		"leaves_digest":                 corrupt(func(s *StoredBatch) { s.LeavesDigest = long }),
		"a stored tx hash that is none": corrupt(func(s *StoredBatch) { s.TxHash = long }),
		"tx hash": func() error {
			return manager.MarkAnchored(ctx, batch.IssuerDID, batch.ExternalTreeID, long)
		},
		"another stored tx hash": func() error {
			changed := good
			changed.TxHash = long
			store.batches[key] = changed

			return manager.MarkAnchored(ctx, batch.IssuerDID, batch.ExternalTreeID, testTxHash)
		},
		"no batch for a long key": func() error {
			return NewManager(emptyStore{}).ValidateStoredBatch(ctx, long, long)
		},
		"another batch for a long key": func() error {
			return NewManager(wrongBatchStore{answer: StoredBatch{IssuerDID: long, ExternalTreeID: long}}).
				ValidateStoredBatch(ctx, long+"y", long)
		},
		"a long tree not anchored": func() error {
			_, err := NewManager(wrongBatchStore{answer: StoredBatch{IssuerDID: "i", ExternalTreeID: long}}).
				GenerateReceipt(ctx, "i", long, testTxHash)

			return err
		},
	}
	for name, call := range calls {
		err := call()
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if n := len(err.Error()); n > 2<<10 {
			t.Errorf("%s: the error has %d bytes", name, n)
		}
	}
}

// emptyStore reports a miss as success.
type emptyStore struct{ Store }

func (emptyStore) GetBatch(context.Context, string, string) (*StoredBatch, error) { return nil, nil }
