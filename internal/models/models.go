package models

import "time"

type Role string

const (
	RoleSuperAdmin Role = "SUPER_ADMIN"
	RoleIssuer     Role = "ISSUER"
	RoleHolder     Role = "HOLDER"
)

type User struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	Role         Role      `json:"role"`
	IsActive     bool      `json:"is_active"`
	CreatedAt    time.Time `json:"created_at"`
}

type Issuer struct {
	ID                  string `json:"id"`
	UserID              string `json:"user_id"`
	IssuerCode          string `json:"issuer_code"`
	Organization        string `json:"organization"`
	PublicKey           string `json:"public_key"`
	EncryptedPrivateKey string `json:"-"`
	IsActive            bool   `json:"is_active"`
}

// CertificatePayload stores sensitive holder details encrypted with AES-256-GCM off-chain.
type CertificatePayload struct {
	HolderName       string `json:"holder_name"`
	HolderIdentifier string `json:"holder_identifier"`
	HolderEmail      string `json:"holder_email"`
	RevokeReason     string `json:"revoke_reason,omitempty"`
}

type Certificate struct {
	ID               string    `json:"id"`
	CertCode         string    `json:"cert_code"`
	IssuerID         string    `json:"issuer_id"`
	IssuerCode       string    `json:"issuer_code,omitempty"`
	Organization     string    `json:"organization,omitempty"`
	HolderID         string    `json:"holder_id"`
	Title            string    `json:"title"`
	EncryptedPayload string    `json:"-"`
	Payload          *CertificatePayload `json:"payload,omitempty"`
	CertHash         string    `json:"cert_hash"`
	Salt             string    `json:"salt"`
	Status           string    `json:"status"`
	IssueDate        time.Time `json:"issue_date"`
	CreatedAt        time.Time `json:"created_at"`
	BlockIndex       *int64    `json:"block_index,omitempty"`
	BlockHash        string    `json:"block_hash,omitempty"`
	TxID             string    `json:"tx_id,omitempty"`
}

type BlockRef struct {
	ID         string `json:"id"`
	CertID     string `json:"cert_id"`
	BlockIndex int64  `json:"block_index"`
	BlockHash  string `json:"block_hash"`
	TxID       string `json:"tx_id"`
}

type AuditLog struct {
	ID        string    `json:"id"`
	UserID    *string   `json:"user_id,omitempty"`
	Action    string    `json:"action"`
	Details   string    `json:"details"`
	IPAddress string    `json:"ip_address"`
	LogHash   string    `json:"log_hash"`
	CreatedAt time.Time `json:"created_at"`
}
