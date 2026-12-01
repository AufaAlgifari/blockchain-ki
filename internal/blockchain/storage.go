package blockchain

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// ChainStorage handles append-only persistence of blocks across simulated node replicas.
type ChainStorage struct {
	BaseDir  string
	Replicas []string
}

// NewChainStorage initializes chain storage with 3 node replica files.
func NewChainStorage(baseDir string) (*ChainStorage, error) {
	if err := os.MkdirAll(baseDir, 0o750); err != nil {
		return nil, fmt.Errorf("create chain dir: %w", err)
	}
	replicas := []string{
		filepath.Join(baseDir, "node1_chain.jsonl"),
		filepath.Join(baseDir, "node2_chain.jsonl"),
		filepath.Join(baseDir, "node3_chain.jsonl"),
	}
	return &ChainStorage{
		BaseDir:  baseDir,
		Replicas: replicas,
	}, nil
}

// LoadBlocks reads all blocks from the primary replica (node1_chain.jsonl).
func (s *ChainStorage) LoadBlocks() ([]Block, error) {
	primary := s.Replicas[0]
	f, err := os.Open(primary)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open chain file: %w", err)
	}
	defer f.Close()

	var blocks []Block
	scanner := bufio.NewScanner(f)
	// Allow up to 4MB per block line
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var b Block
		if err := json.Unmarshal(line, &b); err != nil {
			return nil, fmt.Errorf("unmarshal block: %w", err)
		}
		blocks = append(blocks, b)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan chain file: %w", err)
	}
	return blocks, nil
}

// AppendBlock appends a committed block to all node replicas (append-only).
func (s *ChainStorage) AppendBlock(b Block) error {
	line, err := json.Marshal(b)
	if err != nil {
		return fmt.Errorf("marshal block: %w", err)
	}
	line = append(line, '\n')

	for _, path := range s.Replicas {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			return fmt.Errorf("open replica %s: %w", path, err)
		}
		if _, err := f.Write(line); err != nil {
			f.Close()
			return fmt.Errorf("write replica %s: %w", path, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("close replica %s: %w", path, err)
		}
	}
	return nil
}

// OverwritePrimaryForTamperDemo overwrites node1_chain.jsonl ONLY for ST-02 / ST-03 / ST-06 security testing & demo.
func (s *ChainStorage) OverwritePrimaryForTamperDemo(blocks []Block) error {
	primary := s.Replicas[0]
	f, err := os.OpenFile(primary, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()

	for _, b := range blocks {
		line, err := json.Marshal(b)
		if err != nil {
			return err
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			return err
		}
	}
	return nil
}
