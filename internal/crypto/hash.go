package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// SHA256Hex computes the lowercase hex-encoded SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// GenerateSalt returns a cryptographically random 16-byte hex string (32 hex chars).
func GenerateSalt() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// ComputeCertHash computes the deterministic SHA-256 hash of a certificate's canonical fields.
// canonical = cert_code | holder_name | holder_id | title | issue_date | issuer_id | salt
func ComputeCertHash(certCode, holderName, holderID, title string, issueDate time.Time, issuerID, salt string) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s",
		certCode,
		holderName,
		holderID,
		title,
		issueDate.UTC().Format("2006-01-02"),
		issuerID,
		salt,
	)
	return SHA256Hex([]byte(canonical))
}

// ComputeHolderRef computes a privacy-preserving on-chain reference for the holder.
func ComputeHolderRef(holderIdentifier, salt string) string {
	return SHA256Hex([]byte(holderIdentifier + "|" + salt))
}
