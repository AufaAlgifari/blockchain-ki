package blockchain

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"sertichain/internal/crypto"
)

type Block struct {
	Index        uint64        `json:"index"`
	Timestamp    time.Time     `json:"timestamp"`
	PrevHash     string        `json:"prev_hash"`
	MerkleRoot   string        `json:"merkle_root"`
	Validator    string        `json:"validator"`
	Signature    string        `json:"signature"`
	Hash         string        `json:"hash"`
	Transactions []Transaction `json:"transactions"`
}

// ComputeHash computes the SHA-256 hash of the block header.
func (b *Block) ComputeHash() string {
	payload := fmt.Sprintf("%d|%s|%s|%s|%s",
		b.Index,
		b.Timestamp.UTC().Format(time.RFC3339Nano),
		b.PrevHash,
		b.MerkleRoot,
		b.Validator,
	)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// Seal finalizes MerkleRoot, Hash, and signs the block with the validator's private key.
func (b *Block) Seal(priv *ecdsa.PrivateKey) error {
	b.MerkleRoot = ComputeMerkleRoot(b.Transactions)
	b.Hash = b.ComputeHash()
	sigHex, err := crypto.SignASN1Hex(priv, []byte(b.Hash))
	if err != nil {
		return fmt.Errorf("sign block: %w", err)
	}
	b.Signature = sigHex
	return nil
}

// VerifySignature checks the validator's ECDSA signature over the block hash.
func (b *Block) VerifySignature(pub *ecdsa.PublicKey) bool {
	if pub == nil || b.Signature == "" || b.Hash == "" {
		return false
	}
	return crypto.VerifyASN1Hex(pub, []byte(b.Hash), b.Signature)
}
