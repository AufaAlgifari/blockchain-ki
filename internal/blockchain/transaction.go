package blockchain

import (
	"crypto/ecdsa"
	"fmt"
	"time"

	"sertichain/internal/crypto"
)

type TxType string

const (
	TxIssue          TxType = "ISSUE"
	TxRevoke         TxType = "REVOKE"
	TxRegisterIssuer TxType = "REGISTER_ISSUER"
)

type Transaction struct {
	ID              string    `json:"tx_id"`
	Type            TxType    `json:"type"`
	CertID          string    `json:"cert_id,omitempty"`
	CertHash        string    `json:"cert_hash,omitempty"`
	IssuerID        string    `json:"issuer_id"`
	HolderRef       string    `json:"holder_ref,omitempty"`
	ReasonHash      string    `json:"reason_hash,omitempty"`
	TargetPublicKey string    `json:"target_public_key,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
	Nonce           string    `json:"nonce"`
	Signature       string    `json:"signature"`
	PublicKey       string    `json:"public_key"`
}

// SigningBytes returns the deterministic byte representation signed by the issuer/admin.
func (tx *Transaction) SigningBytes() []byte {
	payload := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%s",
		tx.Type,
		tx.CertID,
		tx.CertHash,
		tx.IssuerID,
		tx.HolderRef,
		tx.ReasonHash,
		tx.TargetPublicKey,
		tx.Timestamp.UTC().Format(time.RFC3339Nano),
		tx.Nonce,
	)
	return []byte(payload)
}

// ComputeID computes the deterministic SHA-256 transaction ID.
func (tx *Transaction) ComputeID() string {
	return crypto.SHA256Hex(tx.SigningBytes())
}

// Sign signs the transaction using the given ECDSA private key and sets ID, PublicKey, and Signature.
func (tx *Transaction) Sign(priv *ecdsa.PrivateKey) error {
	if tx.Timestamp.IsZero() {
		tx.Timestamp = time.Now().UTC()
	}
	if tx.Nonce == "" {
		salt, err := crypto.GenerateSalt()
		if err != nil {
			return err
		}
		tx.Nonce = salt
	}
	pubHex, err := crypto.EncodePublicKeyHex(&priv.PublicKey)
	if err != nil {
		return err
	}
	tx.PublicKey = pubHex
	tx.ID = tx.ComputeID()

	sigHex, err := crypto.SignASN1Hex(priv, tx.SigningBytes())
	if err != nil {
		return err
	}
	tx.Signature = sigHex
	return nil
}

// Verify checks the transaction ID and ECDSA signature.
func (tx *Transaction) Verify() bool {
	if tx.ID == "" || tx.Signature == "" || tx.PublicKey == "" {
		return false
	}
	if tx.ID != tx.ComputeID() {
		return false
	}
	pub, err := crypto.DecodePublicKeyHex(tx.PublicKey)
	if err != nil {
		return false
	}
	return crypto.VerifyASN1Hex(pub, tx.SigningBytes(), tx.Signature)
}
