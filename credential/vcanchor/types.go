package vcanchor

const HashSchemeKeccak256SortedPairsNoLeafHashV1 = "keccak256-sorted-pairs-no-leaf-hash-v1"

// MaxLeavesPerBatch caps how many VC hashes a single batch (one Merkle root)
// may contain. It bounds the memory used while building the tree and generating
// proofs, and it is also the cap Authen Service enforces on a submitted root
// (EXTERNAL_MERKLE_MAX_LEAF_COUNT, default 10000). Raising it here alone only moves
// the rejection from BuildBatch to submit time — the service has to be raised too.
// Split larger sets across multiple batches/roots.
const MaxLeavesPerBatch = 10000

type BatchInput struct {
	IssuerDID      string
	ExternalTreeID string
	// VCHashes are the leaves, in order. Compute each one from the credential the
	// issuer signed. Never anchor a hash someone hands in: whoever chooses a leaf
	// can choose keccak256(a, b), and a then verifies as anchored by this issuer,
	// one step below the leaf.
	VCHashes []string
}

type Batch struct {
	IssuerDID      string `json:"issuer_did"`
	ExternalTreeID string `json:"external_tree_id"`
	Root           string `json:"root"`
	LeafCount      int    `json:"leaf_count"`
	HashScheme     string `json:"hash_scheme"`
	LeavesDigest   string `json:"leaves_digest"`

	leavesByHash map[[32]byte]int
	leaves       [][]byte
}

type Receipt struct {
	IssuerDID      string   `json:"issuer_did"`
	ExternalTreeID string   `json:"external_tree_id"`
	VCHash         string   `json:"vc_hash"`
	LeafIndex      int      `json:"leaf_index"`
	LeafCount      int      `json:"leaf_count"`
	Root           string   `json:"root"`
	Proof          []string `json:"proof"`
	TxHash         string   `json:"tx_hash,omitempty"`
	HashScheme     string   `json:"hash_scheme"`
}

type StoredBatch struct {
	IssuerDID       string   `json:"issuer_did"`
	ExternalTreeID  string   `json:"external_tree_id"`
	Root            string   `json:"root"`
	LeafCount       int      `json:"leaf_count"`
	HashScheme      string   `json:"hash_scheme"`
	LeavesDigest    string   `json:"leaves_digest"`
	OrderedVCHashes []string `json:"ordered_vc_hashes"`
	TxHash          string   `json:"tx_hash,omitempty"`
	// Status is the batch's local lifecycle state, not the service's: "created" when
	// the SDK first hands the batch to the Store, then whatever the Store writes in
	// MarkAnchored.
	Status           string `json:"status"`
	AnchoredAtUnix   int64  `json:"anchored_at_unix,omitempty"`
	CreatedAtUnix    int64  `json:"created_at_unix"`
	LastModifiedUnix int64  `json:"last_modified_unix"`
}
