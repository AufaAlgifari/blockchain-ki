package blockchain

import (
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"sertichain/internal/crypto"
)

// AuthorityNode represents a Proof-of-Authority validator node.
type AuthorityNode struct {
	ID         string            `json:"id"`
	PublicKey  string            `json:"public_key"`
	PrivateKey *ecdsa.PrivateKey `json:"-"`
	PrivHex    string            `json:"private_key,omitempty"`
}

// PoAConsensus manages authority nodes, round-robin leader selection, quorum voting, and issuer whitelist.
type PoAConsensus struct {
	Nodes          []*AuthorityNode
	NodeByID       map[string]*AuthorityNode
	TrustedIssuers map[string]string // issuer_id -> public_key hex
}

type authorityConfigFile struct {
	Nodes []AuthorityNode `json:"nodes"`
}

// NewPoAConsensus initializes or loads 3 authority nodes from configDir.
func NewPoAConsensus(configDir string) (*PoAConsensus, error) {
	c := &PoAConsensus{
		NodeByID:       make(map[string]*AuthorityNode),
		TrustedIssuers: make(map[string]string),
	}

	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return nil, fmt.Errorf("create config dir: %w", err)
	}
	cfgPath := filepath.Join(configDir, "authorities.json")

	if data, err := os.ReadFile(cfgPath); err == nil {
		var cfg authorityConfigFile
		if err := json.Unmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("parse authorities.json: %w", err)
		}
		for i := range cfg.Nodes {
			n := cfg.Nodes[i]
			priv, err := crypto.DecodePrivateKeyHex(n.PrivHex)
			if err != nil {
				return nil, fmt.Errorf("decode authority %s key: %w", n.ID, err)
			}
			node := &AuthorityNode{
				ID:         n.ID,
				PublicKey:  n.PublicKey,
				PrivateKey: priv,
				PrivHex:    n.PrivHex,
			}
			c.Nodes = append(c.Nodes, node)
			c.NodeByID[node.ID] = node
		}
		return c, nil
	}

	// Generate 3 authority nodes for PoA simulation
	var cfg authorityConfigFile
	for i := 1; i <= 3; i++ {
		priv, err := crypto.GenerateECDSAKeyPair()
		if err != nil {
			return nil, err
		}
		pubHex, err := crypto.EncodePublicKeyHex(&priv.PublicKey)
		if err != nil {
			return nil, err
		}
		privHex, err := crypto.EncodePrivateKeyHex(priv)
		if err != nil {
			return nil, err
		}
		node := &AuthorityNode{
			ID:         fmt.Sprintf("authority-node-%d", i),
			PublicKey:  pubHex,
			PrivateKey: priv,
			PrivHex:    privHex,
		}
		c.Nodes = append(c.Nodes, node)
		c.NodeByID[node.ID] = node
		cfg.Nodes = append(cfg.Nodes, *node)
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		return nil, fmt.Errorf("write authorities.json: %w", err)
	}
	return c, nil
}

// SelectValidator picks the round-robin authority node for blockIndex.
func (p *PoAConsensus) SelectValidator(blockIndex uint64) (*AuthorityNode, error) {
	if len(p.Nodes) == 0 {
		return nil, fmt.Errorf("no authority nodes configured")
	}
	idx := int(blockIndex % uint64(len(p.Nodes)))
	return p.Nodes[idx], nil
}

// RegisterIssuer adds or updates an issuer's public key in the trusted whitelist.
func (p *PoAConsensus) RegisterIssuer(issuerID, pubHex string) {
	p.TrustedIssuers[issuerID] = pubHex
}

// IsIssuerAuthorized checks whether an issuer's public key is in the whitelist.
func (p *PoAConsensus) IsIssuerAuthorized(issuerID, pubHex string) bool {
	if issuerID == "SUPER_ADMIN" {
		// Super admin can submit REGISTER_ISSUER; check against node-1 or any authority key if needed,
		// or allow if signed by a registered admin key.
		for _, n := range p.Nodes {
			if n.PublicKey == pubHex {
				return true
			}
		}
	}
	expected, ok := p.TrustedIssuers[issuerID]
	return ok && expected == pubHex
}

// VerifyBlockByAuthority verifies a block's validator, hash, merkle root, signature, and prevHash.
func (p *PoAConsensus) VerifyBlock(b Block, prev Block) error {
	if b.Index > 0 && b.PrevHash != prev.Hash {
		return fmt.Errorf("block %d: prev_hash mismatch", b.Index)
	}
	if b.Hash != b.ComputeHash() {
		return fmt.Errorf("block %d: block hash mismatch (content tampered)", b.Index)
	}
	if b.MerkleRoot != ComputeMerkleRoot(b.Transactions) {
		return fmt.Errorf("block %d: merkle root mismatch (transactions tampered)", b.Index)
	}
	node, ok := p.NodeByID[b.Validator]
	if !ok {
		return fmt.Errorf("block %d: unknown validator %q", b.Index, b.Validator)
	}
	if !b.VerifySignature(&node.PrivateKey.PublicKey) {
		return fmt.Errorf("block %d: invalid validator signature", b.Index)
	}
	for _, tx := range b.Transactions {
		if !tx.Verify() {
			return fmt.Errorf("block %d: transaction %s integrity/signature invalid", b.Index, tx.ID)
		}
	}
	return nil
}

// ReachQuorum simulates PoA voting across all authority nodes and requires > 50% approval.
func (p *PoAConsensus) ReachQuorum(b Block, prev Block) (int, int, error) {
	votes := 0
	for range p.Nodes {
		if err := p.VerifyBlock(b, prev); err == nil {
			votes++
		}
	}
	total := len(p.Nodes)
	if votes*2 <= total {
		return votes, total, fmt.Errorf("quorum not reached: %d/%d votes", votes, total)
	}
	return votes, total, nil
}
