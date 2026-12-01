package blockchain

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

type ValidationReport struct {
	Valid        bool   `json:"valid"`
	BlockCount   int    `json:"block_count"`
	FailedBlock  *int   `json:"failed_block,omitempty"`
	ErrorMessage string `json:"error_message,omitempty"`
	CheckedAt    string `json:"checked_at"`
}

type Chain struct {
	mu        sync.RWMutex
	Blocks    []Block
	Consensus *PoAConsensus
	Storage   *ChainStorage
	SeenTxIDs map[string]bool
}

// NewChain initializes or loads the blockchain from storage and creates a Genesis block if empty.
func NewChain(dataDir string) (*Chain, error) {
	consensus, err := NewPoAConsensus(dataDir)
	if err != nil {
		return nil, err
	}
	storage, err := NewChainStorage(dataDir)
	if err != nil {
		return nil, err
	}

	c := &Chain{
		Consensus: consensus,
		Storage:   storage,
		SeenTxIDs: make(map[string]bool),
	}

	blocks, err := storage.LoadBlocks()
	if err != nil {
		return nil, err
	}

	if len(blocks) == 0 {
		genesis, err := c.createGenesisBlock()
		if err != nil {
			return nil, err
		}
		if err := storage.AppendBlock(genesis); err != nil {
			return nil, err
		}
		c.Blocks = []Block{genesis}
	} else {
		c.Blocks = blocks
		c.rebuildIndexes()
	}

	return c, nil
}

func (c *Chain) createGenesisBlock() (Block, error) {
	validator, err := c.Consensus.SelectValidator(0)
	if err != nil {
		return Block{}, err
	}
	genesis := Block{
		Index:        0,
		Timestamp:    time.Now().UTC(),
		PrevHash:     strings.Repeat("0", 64),
		Validator:    validator.ID,
		Transactions: []Transaction{},
	}
	if err := genesis.Seal(validator.PrivateKey); err != nil {
		return Block{}, err
	}
	return genesis, nil
}

func (c *Chain) rebuildIndexes() {
	for _, b := range c.Blocks {
		for _, tx := range b.Transactions {
			c.SeenTxIDs[tx.ID] = true
			if tx.Type == TxRegisterIssuer && tx.TargetPublicKey != "" {
				// Target cert_id holds the registered issuer_id for REGISTER_ISSUER
				c.Consensus.RegisterIssuer(tx.CertID, tx.TargetPublicKey)
			}
		}
	}
}

// AdminPrivateKey returns the primary authority node's private key for signing REGISTER_ISSUER transactions.
func (c *Chain) AdminAuthority() *AuthorityNode {
	return c.Consensus.Nodes[0]
}

// SubmitTransactions validates a batch of transactions, runs PoA consensus, and appends a new block.
func (c *Chain) SubmitTransactions(txs []Transaction) (Block, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(txs) == 0 {
		return Block{}, fmt.Errorf("no transactions to submit")
	}

	for _, tx := range txs {
		if c.SeenTxIDs[tx.ID] {
			return Block{}, fmt.Errorf("replay rejected: duplicate tx_id %s", tx.ID)
		}
		if !tx.Verify() {
			return Block{}, fmt.Errorf("invalid transaction signature for tx %s", tx.ID)
		}
		if !c.Consensus.IsIssuerAuthorized(tx.IssuerID, tx.PublicKey) {
			return Block{}, fmt.Errorf("unauthorized issuer %q or public key mismatch", tx.IssuerID)
		}
	}

	prev := c.Blocks[len(c.Blocks)-1]
	nextIndex := prev.Index + 1

	validator, err := c.Consensus.SelectValidator(nextIndex)
	if err != nil {
		return Block{}, err
	}

	block := Block{
		Index:        nextIndex,
		Timestamp:    time.Now().UTC(),
		PrevHash:     prev.Hash,
		Validator:    validator.ID,
		Transactions: txs,
	}
	if err := block.Seal(validator.PrivateKey); err != nil {
		return Block{}, err
	}

	if _, _, err := c.Consensus.ReachQuorum(block, prev); err != nil {
		return Block{}, err
	}

	if err := c.Storage.AppendBlock(block); err != nil {
		return Block{}, err
	}

	c.Blocks = append(c.Blocks, block)
	for _, tx := range txs {
		c.SeenTxIDs[tx.ID] = true
		if tx.Type == TxRegisterIssuer && tx.TargetPublicKey != "" {
			c.Consensus.RegisterIssuer(tx.CertID, tx.TargetPublicKey)
		}
	}

	return block, nil
}

// Validate checks the integrity of the entire blockchain (hash chain, block hashes, merkle roots, signatures).
func (c *Chain) Validate() ValidationReport {
	c.mu.RLock()
	defer c.mu.RUnlock()

	report := ValidationReport{
		Valid:      true,
		BlockCount: len(c.Blocks),
		CheckedAt:  time.Now().UTC().Format(time.RFC3339),
	}

	if len(c.Blocks) == 0 {
		idx := 0
		report.Valid = false
		report.FailedBlock = &idx
		report.ErrorMessage = "chain is empty (missing genesis block)"
		return report
	}

	if err := c.Consensus.VerifyBlock(c.Blocks[0], Block{}); err != nil {
		idx := 0
		report.Valid = false
		report.FailedBlock = &idx
		report.ErrorMessage = err.Error()
		return report
	}

	for i := 1; i < len(c.Blocks); i++ {
		cur := c.Blocks[i]
		prev := c.Blocks[i-1]
		if err := c.Consensus.VerifyBlock(cur, prev); err != nil {
			idx := int(cur.Index)
			report.Valid = false
			report.FailedBlock = &idx
			report.ErrorMessage = err.Error()
			return report
		}
	}
	return report
}

// FindIssueTx searches the chain for the ISSUE transaction matching certCode.
func (c *Chain) FindIssueTx(certCode string) (Transaction, Block, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	for _, b := range c.Blocks {
		for _, tx := range b.Transactions {
			if tx.Type == TxIssue && tx.CertID == certCode {
				return tx, b, true
			}
		}
	}
	return Transaction{}, Block{}, false
}

// IsRevoked checks whether a REVOKE transaction exists for certCode on the chain.
func (c *Chain) IsRevoked(certCode string) (bool, Transaction) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	for i := len(c.Blocks) - 1; i >= 0; i-- {
		for _, tx := range c.Blocks[i].Transactions {
			if tx.Type == TxRevoke && tx.CertID == certCode {
				return true, tx
			}
		}
	}
	return false, Transaction{}
}

// Summary returns chain height and latest block hash.
func (c *Chain) Summary() (uint64, string, int) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if len(c.Blocks) == 0 {
		return 0, "", 0
	}
	last := c.Blocks[len(c.Blocks)-1]
	txCount := 0
	for _, b := range c.Blocks {
		txCount += len(b.Transactions)
	}
	return last.Index, last.Hash, txCount
}

// ListBlocks returns a paginated slice of blocks (newest first).
func (c *Chain) ListBlocks(page, limit int) ([]Block, int) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	total := len(c.Blocks)
	if page < 1 {
		page = 1
	}
	if limit < 1 {
		limit = 20
	}

	reversed := make([]Block, 0, total)
	for i := total - 1; i >= 0; i-- {
		reversed = append(reversed, c.Blocks[i])
	}

	start := (page - 1) * limit
	if start >= total {
		return []Block{}, total
	}
	end := start + limit
	if end > total {
		end = total
	}
	return reversed[start:end], total
}

// GetBlock returns a block by its index.
func (c *Chain) GetBlock(index uint64) (Block, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if int(index) >= len(c.Blocks) {
		return Block{}, false
	}
	return c.Blocks[index], true
}

// GetMerkleProof returns the Merkle proof and block info for a given tx_id.
func (c *Chain) GetMerkleProof(txID string) (uint64, string, []MerkleProofItem, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	for _, b := range c.Blocks {
		if proof, ok := GenerateMerkleProof(b.Transactions, txID); ok {
			return b.Index, b.MerkleRoot, proof, true
		}
	}
	return 0, "", nil, false
}

// TamperBlockForDemo modifies a transaction's cert_hash in memory and on primary storage to demonstrate tamper detection (ST-02).
func (c *Chain) TamperBlockForDemo(blockIndex uint64, tamperedHash string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if int(blockIndex) >= len(c.Blocks) {
		return fmt.Errorf("block %d not found", blockIndex)
	}
	if len(c.Blocks[blockIndex].Transactions) == 0 {
		return fmt.Errorf("block %d has no transactions to tamper", blockIndex)
	}
	c.Blocks[blockIndex].Transactions[0].CertHash = tamperedHash
	return c.Storage.OverwritePrimaryForTamperDemo(c.Blocks)
}

// ReloadFromStorage reloads blocks from primary storage (useful for resetting or testing ST-03).
func (c *Chain) ReloadFromStorage() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	blocks, err := c.Storage.LoadBlocks()
	if err != nil {
		return err
	}
	c.Blocks = blocks
	c.SeenTxIDs = make(map[string]bool)
	c.rebuildIndexes()
	return nil
}
