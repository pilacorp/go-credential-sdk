package vcanchor

import (
	"fmt"

	"github.com/pilacorp/go-credential-sdk/credential/internal/errtext"
)

// VerifyReceiptForVC reports whether receipt proves that the credential with hash
// vcHash is a leaf of the anchored tree. Compute vcHash from the credential being
// verified, never take it from the receipt or from its sender.
//
// The leaf of a credential anchored by v1.15.1 or earlier can be vc.LegacyHash
// instead of Hash: try it when Hash gives false. Two credentials that differ only
// in what those releases left unsigned share it, so a true then says nothing about
// such a member.
//
// anchoredRoot is a root you have confirmed on chain. A receipt names one, and
// anyone can build a tree and a receipt that agree with each other, so ask
// vccontract's IsRootAnchored about receipt.TxHash, the issuer address taken from
// the credential, and receipt.Root. Once that is true, receipt.Root is the
// anchored root.
//
// anchoredLeafCount is the count the issuer submitted with that root. The chain
// does not record it and Authen Service gives it only to the issuer, so any other
// verifier gets it from the issuer, not from the holder: a sender who may choose it
// picks the count that fits a proof lifted from higher up the tree. Without it, use
// vccontract's VerifyVCHashByTx with your own hash as Leaf.
//
// A true covers vc_hash, root, leaf_count, proof and hash_scheme. It says nothing
// about issuer_did, external_tree_id, leaf_index and tx_hash, which are the
// sender's word: the pairs are sorted before hashing, so a proof does not fix a
// position either.
//
// A vcHash other than the receipt's, or a receipt that does not prove it, is
// (false, nil). An error means a value could not be read, anchoredLeafCount is not
// positive, or the hash scheme is not supported.
func VerifyReceiptForVC(vcHash string, receipt Receipt, anchoredRoot string, anchoredLeafCount int) (bool, error) {
	want, _, err := normalizeHash32(vcHash)
	if err != nil {
		return false, fmt.Errorf("invalid vc hash: %w", err)
	}
	got, _, err := normalizeHash32(receipt.VCHash)
	if err != nil {
		return false, fmt.Errorf("invalid vc_hash of the receipt: %w", err)
	}
	if got != want {
		return false, nil
	}

	return VerifyReceiptLocal(receipt, anchoredRoot, anchoredLeafCount)
}

// VerifyReceiptLocal checks that receipt's vc_hash and proof fold to the anchored
// root, and that the proof is the right length for a leaf. See VerifyReceiptForVC
// for where anchoredRoot and anchoredLeafCount come from.
//
// Deprecated: use VerifyReceiptForVC. A true here says that some leaf is in the
// tree and not which credential it belongs to, so a receipt of another credential
// passes too.
func VerifyReceiptLocal(receipt Receipt, anchoredRoot string, anchoredLeafCount int) (bool, error) {
	if receipt.HashScheme != HashSchemeKeccak256SortedPairsNoLeafHashV1 {
		return false, fmt.Errorf("unsupported hash_scheme %q", errtext.Clip(receipt.HashScheme))
	}

	_, leaf, err := normalizeHash32(receipt.VCHash)
	if err != nil {
		return false, err
	}
	normalizedReceiptRoot, _, err := normalizeHash32(receipt.Root)
	if err != nil {
		return false, err
	}
	normalizedAnchoredRoot, root, err := normalizeHash32(anchoredRoot)
	if err != nil {
		return false, fmt.Errorf("invalid anchored root: %w", err)
	}
	// Fold against the anchored root, and reject a receipt that claims a different one
	// rather than quietly verifying it against the value the caller supplied.
	if normalizedReceiptRoot != normalizedAnchoredRoot {
		return false, nil
	}

	// Without this the offline path is weaker than the server's: an internal node
	// recomputed from any published receipt folds to the same root and would verify
	// as a VC hash. A real leaf always carries exactly ceil(log2(leaf_count))
	// siblings, so the length pins the value to the bottom of the tree — but only
	// when the count is the anchored one, which is why the receipt's own claim is
	// checked against it rather than trusted.
	if anchoredLeafCount <= 0 {
		return false, fmt.Errorf("anchored leaf_count is required")
	}
	if receipt.LeafCount != anchoredLeafCount {
		return false, nil
	}
	if want := proofLen(anchoredLeafCount); len(receipt.Proof) != want {
		return false, nil
	}

	proof := make([][]byte, len(receipt.Proof))
	for i, sibling := range receipt.Proof {
		_, raw, err := normalizeHash32(sibling)
		if err != nil {
			return false, fmt.Errorf("invalid proof[%d]: %w", i, err)
		}
		proof[i] = raw
	}

	return verifyProof(leaf, proof, root), nil
}
