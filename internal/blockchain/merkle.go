package blockchain

import (
	"crypto/sha256"
	"encoding/hex"
)

type MerkleProofItem struct {
	Hash     string `json:"hash"`
	Position string `json:"position"` // "left" or "right"
}

// ComputeMerkleRoot computes the Merkle root hex string of a slice of transactions.
func ComputeMerkleRoot(txs []Transaction) string {
	if len(txs) == 0 {
		empty := sha256.Sum256(nil)
		return hex.EncodeToString(empty[:])
	}

	level := make([][]byte, 0, len(txs))
	for _, tx := range txs {
		h := sha256.Sum256([]byte(tx.ComputeID()))
		level = append(level, h[:])
	}

	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		next := make([][]byte, 0, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			combined := append(append([]byte{}, level[i]...), level[i+1]...)
			h := sha256.Sum256(combined)
			next = append(next, h[:])
		}
		level = next
	}
	return hex.EncodeToString(level[0])
}

// GenerateMerkleProof builds a Merkle inclusion proof for the given txID.
func GenerateMerkleProof(txs []Transaction, txID string) ([]MerkleProofItem, bool) {
	if len(txs) == 0 {
		return nil, false
	}

	targetIdx := -1
	level := make([][]byte, 0, len(txs))
	for i, tx := range txs {
		if tx.ID == txID {
			targetIdx = i
		}
		h := sha256.Sum256([]byte(tx.ID))
		level = append(level, h[:])
	}
	if targetIdx == -1 {
		return nil, false
	}

	var proof []MerkleProofItem
	idx := targetIdx

	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}

		if idx%2 == 0 {
			proof = append(proof, MerkleProofItem{
				Hash:     hex.EncodeToString(level[idx+1]),
				Position: "right",
			})
		} else {
			proof = append(proof, MerkleProofItem{
				Hash:     hex.EncodeToString(level[idx-1]),
				Position: "left",
			})
		}

		next := make([][]byte, 0, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			combined := append(append([]byte{}, level[i]...), level[i+1]...)
			h := sha256.Sum256(combined)
			next = append(next, h[:])
		}
		level = next
		idx /= 2
	}

	return proof, true
}

// VerifyMerkleProof verifies a Merkle inclusion proof for txID against merkleRoot.
func VerifyMerkleProof(txID, merkleRoot string, proof []MerkleProofItem) bool {
	cur := sha256.Sum256([]byte(txID))
	curSlice := cur[:]

	for _, item := range proof {
		sibling, err := hex.DecodeString(item.Hash)
		if err != nil {
			return false
		}
		var combined []byte
		if item.Position == "left" {
			combined = append(append([]byte{}, sibling...), curSlice...)
		} else {
			combined = append(append([]byte{}, curSlice...), sibling...)
		}
		next := sha256.Sum256(combined)
		curSlice = next[:]
	}

	return hex.EncodeToString(curSlice) == merkleRoot
}
