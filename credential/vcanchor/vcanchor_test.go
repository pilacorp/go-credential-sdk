package vcanchor

import (
	"fmt"
	"strings"
	"testing"
)

func TestBuildBatchGeneratesVerifiableReceipt(t *testing.T) {
	hashes := []string{
		"0x0000000000000000000000000000000000000000000000000000000000000001",
		"0x0000000000000000000000000000000000000000000000000000000000000002",
		"0x0000000000000000000000000000000000000000000000000000000000000003",
		"0x0000000000000000000000000000000000000000000000000000000000000004",
	}

	batch, err := BuildBatch(BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-001",
		VCHashes:       hashes,
	})
	if err != nil {
		t.Fatalf("BuildBatch returned error: %v", err)
	}

	if batch.HashScheme != HashSchemeKeccak256SortedPairsNoLeafHashV1 {
		t.Fatalf("unexpected hash scheme: %s", batch.HashScheme)
	}
	if batch.LeafCount != len(hashes) {
		t.Fatalf("unexpected leaf count: got %d want %d", batch.LeafCount, len(hashes))
	}
	if !strings.HasPrefix(batch.Root, "0x") || len(batch.Root) != 66 {
		t.Fatalf("root should be 0x-prefixed 32-byte hex, got %q", batch.Root)
	}

	receipt, err := batch.Receipt(hashes[2], testTxHash)
	if err != nil {
		t.Fatalf("Receipt returned error: %v", err)
	}
	if receipt.LeafIndex != 2 {
		t.Fatalf("unexpected leaf index: got %d want 2", receipt.LeafIndex)
	}
	if len(receipt.Proof) != 2 {
		t.Fatalf("unexpected proof length: got %d want 2", len(receipt.Proof))
	}

	verified, err := VerifyReceiptLocal(*receipt, batch.Root, len(hashes))
	if err != nil {
		t.Fatalf("VerifyReceiptLocal returned error: %v", err)
	}
	if !verified {
		t.Fatal("receipt should verify")
	}
}

func TestVerifyReceiptLocalRejectsTamperedLeaf(t *testing.T) {
	batch, err := BuildBatch(BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-001",
		VCHashes: []string{
			"0x0000000000000000000000000000000000000000000000000000000000000001",
			"0x0000000000000000000000000000000000000000000000000000000000000002",
			"0x0000000000000000000000000000000000000000000000000000000000000003",
		},
	})
	if err != nil {
		t.Fatalf("BuildBatch returned error: %v", err)
	}

	receipt, err := batch.Receipt("0x0000000000000000000000000000000000000000000000000000000000000002", testTxHash)
	if err != nil {
		t.Fatalf("Receipt returned error: %v", err)
	}

	receipt.VCHash = "0x0000000000000000000000000000000000000000000000000000000000000009"

	verified, err := VerifyReceiptLocal(*receipt, batch.Root, 3)
	if err != nil {
		t.Fatalf("VerifyReceiptLocal returned error: %v", err)
	}
	if verified {
		t.Fatal("tampered receipt should not verify")
	}
}

func TestBuildBatchRejectsDuplicateHashes(t *testing.T) {
	_, err := BuildBatch(BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-001",
		VCHashes: []string{
			"0x0000000000000000000000000000000000000000000000000000000000000001",
			"0000000000000000000000000000000000000000000000000000000000000001",
		},
	})
	if err == nil {
		t.Fatal("expected duplicate hash error")
	}
}

// proofLen is what stops an internal node from passing as a leaf, so it must match
// the tree builder exactly. Cross-check the formula against real proofs rather than
// trusting it, including the odd-leaf shapes where the last node pairs with itself.
func TestProofLenMatchesGeneratedProofs(t *testing.T) {
	for leafCount := 1; leafCount <= 40; leafCount++ {
		leaves := make([][]byte, leafCount)
		for i := range leaves {
			leaf := make([]byte, 32)
			leaf[30] = byte(i / 256)
			leaf[31] = byte(i % 256)
			leaves[i] = leaf
		}

		for _, idx := range []int{0, leafCount / 2, leafCount - 1} {
			proof, err := merkleProof(leaves, idx)
			if err != nil {
				t.Fatalf("merkleProof(leafCount=%d, idx=%d) returned error: %v", leafCount, idx, err)
			}
			if got := proofLen(leafCount); got != len(proof) {
				t.Errorf("leafCount=%d idx=%d: proofLen=%d but real proof has %d siblings",
					leafCount, idx, got, len(proof))
			}
		}
	}
}

// A batch-issued receipt must carry leaf_count and still verify end to end.
func TestReceiptCarriesLeafCountAndVerifies(t *testing.T) {
	hashes := []string{
		"0x0000000000000000000000000000000000000000000000000000000000000001",
		"0x0000000000000000000000000000000000000000000000000000000000000002",
		"0x0000000000000000000000000000000000000000000000000000000000000003",
	}

	batch, err := BuildBatch(BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-leafcount",
		VCHashes:       hashes,
	})
	if err != nil {
		t.Fatalf("BuildBatch returned error: %v", err)
	}

	receipt, err := batch.Receipt(hashes[1], testTxHash)
	if err != nil {
		t.Fatalf("Receipt returned error: %v", err)
	}
	if receipt.LeafCount != len(hashes) {
		t.Fatalf("receipt leaf_count = %d, want %d", receipt.LeafCount, len(hashes))
	}

	ok, err := VerifyReceiptLocal(*receipt, batch.Root, len(hashes))
	if err != nil {
		t.Fatalf("VerifyReceiptLocal returned error: %v", err)
	}
	if !ok {
		t.Fatal("a genuine receipt must verify")
	}
}

// Merkle second-preimage: leaves go into the tree unhashed, so an internal node
// recomputed from a published receipt folds to the same root. The offline verifier
// must reject it just as the server does.
func TestVerifyReceiptLocalRejectsInternalNodeAsLeaf(t *testing.T) {
	hashes := []string{
		"0x0000000000000000000000000000000000000000000000000000000000000001",
		"0x0000000000000000000000000000000000000000000000000000000000000002",
		"0x0000000000000000000000000000000000000000000000000000000000000003",
		"0x0000000000000000000000000000000000000000000000000000000000000004",
	}

	batch, err := BuildBatch(BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-preimage",
		VCHashes:       hashes,
	})
	if err != nil {
		t.Fatalf("BuildBatch returned error: %v", err)
	}

	// Everything below is derived from the published receipt alone.
	receipt, err := batch.Receipt(hashes[0], testTxHash)
	if err != nil {
		t.Fatalf("Receipt returned error: %v", err)
	}

	_, leaf0, err := normalizeHash32(receipt.VCHash)
	if err != nil {
		t.Fatalf("normalizeHash32 returned error: %v", err)
	}
	_, sibling0, err := normalizeHash32(receipt.Proof[0])
	if err != nil {
		t.Fatalf("normalizeHash32 returned error: %v", err)
	}

	internal := mergeSorted(leaf0, sibling0)

	forged := *receipt
	forged.VCHash = hexHash(internal)
	forged.Proof = receipt.Proof[1:]

	// Guard the test itself: without the length check this really would fold to the
	// root, so the assertion below is meaningful rather than accidentally true.
	_, root, err := normalizeHash32(receipt.Root)
	if err != nil {
		t.Fatalf("normalizeHash32 returned error: %v", err)
	}
	rawProof := make([][]byte, 0, len(forged.Proof))
	for _, s := range forged.Proof {
		_, raw, err := normalizeHash32(s)
		if err != nil {
			t.Fatalf("normalizeHash32 returned error: %v", err)
		}
		rawProof = append(rawProof, raw)
	}
	if !verifyProof(internal, rawProof, root) {
		t.Fatal("test setup: the internal node does not fold to the root")
	}

	// The attacker controls every field of the receipt, so run both moves they have.
	for _, tc := range []struct {
		name      string
		leafCount int
	}{
		// Leaving the real count in place: the proof is now one sibling short.
		{name: "declared count untouched", leafCount: len(hashes)},
		// Shrinking the count so ceil(log2(n)) matches the short proof. Only checking
		// the length against the anchored count catches this one.
		{name: "declared count lowered to fit", leafCount: len(hashes) / 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempt := forged
			attempt.LeafCount = tc.leafCount

			ok, err := VerifyReceiptLocal(attempt, batch.Root, len(hashes))
			if err != nil {
				t.Fatalf("VerifyReceiptLocal returned error: %v", err)
			}
			if ok {
				t.Fatal("an internal node must not verify as a VC hash")
			}
		})
	}
}

func TestVerifyReceiptLocalRejectsReceiptWithoutLeafCount(t *testing.T) {
	receipt := Receipt{
		VCHash:     "0x0000000000000000000000000000000000000000000000000000000000000001",
		Root:       "0x0000000000000000000000000000000000000000000000000000000000000001",
		HashScheme: HashSchemeKeccak256SortedPairsNoLeafHashV1,
	}

	// No anchored count to check against: the caller has nothing to verify with, which
	// is a caller bug rather than a bad receipt, so it is an error and not a false.
	if _, err := VerifyReceiptLocal(receipt, receipt.Root, 0); err == nil {
		t.Fatal("verification without an anchored leaf_count must error")
	}

	ok, err := VerifyReceiptLocal(receipt, receipt.Root, 1)
	if err != nil {
		t.Fatalf("VerifyReceiptLocal returned error: %v", err)
	}
	if ok {
		t.Fatal("a receipt whose leaf_count is missing must not verify")
	}
}

// MaxLeavesPerBatch bounds the memory a single tree can take. Nothing else enforces
// it, so a batch one leaf over the cap must be refused at build time.
func TestBuildBatchRejectsMoreThanMaxLeaves(t *testing.T) {
	hashes := make([]string, MaxLeavesPerBatch+1)
	for i := range hashes {
		hashes[i] = fmt.Sprintf("0x%064x", i+1)
	}

	if _, err := BuildBatch(BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-oversized",
		VCHashes:       hashes,
	}); err == nil {
		t.Fatalf("a batch of %d leaves must be rejected", len(hashes))
	}

	if _, err := BuildBatch(BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-at-cap",
		VCHashes:       hashes[:MaxLeavesPerBatch],
	}); err != nil {
		t.Fatalf("a batch of exactly %d leaves must build: %v", MaxLeavesPerBatch, err)
	}
}

// A receipt is only evidence when it folds to the root the issuer anchored. A forger
// who builds their own tree over their own leaves produces receipts that are perfectly
// self-consistent — same hash scheme, same leaf count, right proof length — so
// checking the proof against receipt.Root alone would verify every one of them.
func TestVerifyReceiptLocalRejectsReceiptFromAForeignTree(t *testing.T) {
	hashes := []string{
		"0x0000000000000000000000000000000000000000000000000000000000000001",
		"0x0000000000000000000000000000000000000000000000000000000000000002",
		"0x0000000000000000000000000000000000000000000000000000000000000003",
		"0x0000000000000000000000000000000000000000000000000000000000000004",
	}

	anchored, err := BuildBatch(BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-real",
		VCHashes:       hashes,
	})
	if err != nil {
		t.Fatalf("BuildBatch returned error: %v", err)
	}

	// Same shape, entirely different leaves: the forged tree has its own root.
	forgedHashes := []string{
		"0x00000000000000000000000000000000000000000000000000000000000000f1",
		"0x00000000000000000000000000000000000000000000000000000000000000f2",
		"0x00000000000000000000000000000000000000000000000000000000000000f3",
		"0x00000000000000000000000000000000000000000000000000000000000000f4",
	}

	forged, err := BuildBatch(BatchInput{
		IssuerDID:      "did:pila:testnet:0xissuer",
		ExternalTreeID: "app-tree-forged",
		VCHashes:       forgedHashes,
	})
	if err != nil {
		t.Fatalf("BuildBatch returned error: %v", err)
	}

	receipt, err := forged.Receipt(forgedHashes[0], testTxHash)
	if err != nil {
		t.Fatalf("Receipt returned error: %v", err)
	}

	// Self-consistent: it verifies against its own root.
	if ok, err := VerifyReceiptLocal(*receipt, forged.Root, len(forgedHashes)); err != nil || !ok {
		t.Fatalf("forged receipt should be self-consistent, got ok=%v err=%v", ok, err)
	}

	ok, err := VerifyReceiptLocal(*receipt, anchored.Root, len(hashes))
	if err != nil {
		t.Fatalf("VerifyReceiptLocal returned error: %v", err)
	}
	if ok {
		t.Fatal("a receipt from a tree the issuer never anchored must not verify")
	}

	// And a receipt that simply lies about which root it belongs to.
	lying := *receipt
	lying.Root = anchored.Root
	if ok, err := VerifyReceiptLocal(lying, anchored.Root, len(hashes)); err != nil || ok {
		t.Fatalf("a proof that does not fold to the anchored root must not verify, got ok=%v err=%v", ok, err)
	}
}

func TestBatchReceiptChecksTheTxHash(t *testing.T) {
	batch := mustBuildBatch(t, "app-tree-001", []string{testTxHash})

	for name, txHash := range badTxHashes {
		if _, err := batch.Receipt(testTxHash, txHash); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// Before the root is anchored there is no transaction to name.
	receipt, err := batch.Receipt(testTxHash, "")
	if err != nil || receipt.TxHash != "" {
		t.Errorf("without a tx hash: receipt = %+v, err = %v", receipt, err)
	}

	receipt, err = batch.Receipt(testTxHash, strings.Repeat("AB", 32))
	if err != nil {
		t.Fatalf("Receipt: %v", err)
	}
	if want := "0x" + strings.Repeat("ab", 32); receipt.TxHash != want {
		t.Errorf("tx hash = %q, want %q", receipt.TxHash, want)
	}
}

func TestVerifyErrorsCutLongValues(t *testing.T) {
	long := strings.Repeat("z", 1<<20)
	batch := mustBuildBatch(t, "app-tree-001", []string{testTxHash})
	good, err := batch.Receipt(testTxHash, "")
	if err != nil {
		t.Fatalf("Receipt: %v", err)
	}

	for name, change := range map[string]func(*Receipt){
		"hash_scheme":        func(r *Receipt) { r.HashScheme = long },
		"vc_hash":            func(r *Receipt) { r.VCHash = long },
		"root, not 32 bytes": func(r *Receipt) { r.Root = strings.Repeat("ab", 1<<19) },
	} {
		receipt := *good
		change(&receipt)
		_, err := VerifyReceiptLocal(receipt, batch.Root, 1)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if n := len(err.Error()); n > 2<<10 {
			t.Errorf("%s: the error has %d bytes", name, n)
		}
	}
}

func TestVerifyReceiptForVC(t *testing.T) {
	// Two leaves, one of them keccak256(a, b): the inner-node claim below shows a
	// as anchored one step under it.
	a, b := make([]byte, 32), make([]byte, 32)
	a[31], b[31] = 0x0a, 0x0b
	hashes := []string{hexHash(mergeSorted(a, b)), fmt.Sprintf("0x%064x", 2)}
	batch := mustBuildBatch(t, "app-tree-001", hashes)
	receipts := make([]Receipt, len(hashes))
	for i, hash := range hashes {
		receipt, err := batch.Receipt(hash, testTxHash)
		if err != nil {
			t.Fatalf("Receipt: %v", err)
		}
		receipts[i] = *receipt
	}

	innerNode := receipts[0]
	innerNode.VCHash = hexHash(a)
	innerNode.Proof = append([]string{hexHash(b)}, innerNode.Proof...)
	innerNodeCount := innerNode
	innerNodeCount.LeafCount = 4
	badReceipt := receipts[0]
	badReceipt.VCHash = "0xtx"

	for _, tc := range []struct {
		name    string
		vcHash  string
		receipt Receipt
		want    bool
		wantErr bool
	}{
		{"its own credential", hashes[0], receipts[0], true, false},
		{"its own credential, no 0x and upper case", strings.ToUpper(hashes[0][2:]), receipts[0], true, false},
		{"another credential of the same tree", hashes[1], receipts[0], false, false},
		{"a value that is no leaf", hexHash(a), innerNode, false, false},
		{"a value that is no leaf, count to fit", hexHash(a), innerNodeCount, false, false},
		{"a hash that is not one", "0xtx", receipts[0], false, true},
		{"no hash", "", receipts[0], false, true},
		{"a receipt whose hash is not one", hashes[0], badReceipt, false, true},
	} {
		got, err := VerifyReceiptForVC(tc.vcHash, tc.receipt, batch.Root, len(hashes))
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("%s: (%v, %v), want (%v, error %v)", tc.name, got, err, tc.want, tc.wantErr)
		}
	}

	// The setup is a real claim: with the count the sender needs, it verifies.
	if ok, err := VerifyReceiptForVC(hexHash(a), innerNodeCount, batch.Root, 4); err != nil || !ok {
		t.Errorf("test setup: the inner-node claim gives (%v, %v) with the count that fits it", ok, err)
	}
}
