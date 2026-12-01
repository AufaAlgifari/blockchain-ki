package repository

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"sertichain/internal/models"
)

type Repository struct {
	db *DB
}

func NewRepository(db *DB) *Repository {
	return &Repository{db: db}
}

// --- Users ---

func (r *Repository) CreateUser(u *models.User) error {
	if u.ID == "" {
		u.ID = uuid.NewString()
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	q := r.db.Rebind(`INSERT INTO users (id, name, email, password_hash, role, is_active, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`)
	_, err := r.db.Conn.Exec(q, u.ID, u.Name, u.Email, u.PasswordHash, string(u.Role), u.IsActive, u.CreatedAt)
	return err
}

func (r *Repository) FindUserByEmail(email string) (*models.User, error) {
	q := r.db.Rebind(`SELECT id, name, email, password_hash, role, is_active, created_at FROM users WHERE email = $1`)
	var u models.User
	var role string
	err := r.db.Conn.QueryRow(q, email).Scan(&u.ID, &u.Name, &u.Email, &u.PasswordHash, &role, &u.IsActive, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	u.Role = models.Role(role)
	return &u, nil
}

func (r *Repository) FindUserByID(id string) (*models.User, error) {
	q := r.db.Rebind(`SELECT id, name, email, password_hash, role, is_active, created_at FROM users WHERE id = $1`)
	var u models.User
	var role string
	err := r.db.Conn.QueryRow(q, id).Scan(&u.ID, &u.Name, &u.Email, &u.PasswordHash, &role, &u.IsActive, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	u.Role = models.Role(role)
	return &u, nil
}

// --- Refresh Tokens ---

func (r *Repository) SaveRefreshToken(userID, tokenHash string, expiresAt time.Time) error {
	id := uuid.NewString()
	q := r.db.Rebind(`INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, revoked) VALUES ($1, $2, $3, $4, FALSE)`)
	_, err := r.db.Conn.Exec(q, id, userID, tokenHash, expiresAt)
	return err
}

func (r *Repository) FindRefreshToken(tokenHash string) (string, time.Time, bool, error) {
	q := r.db.Rebind(`SELECT user_id, expires_at, revoked FROM refresh_tokens WHERE token_hash = $1`)
	var userID string
	var expiresAt time.Time
	var revoked bool
	err := r.db.Conn.QueryRow(q, tokenHash).Scan(&userID, &expiresAt, &revoked)
	return userID, expiresAt, revoked, err
}

func (r *Repository) RevokeRefreshToken(tokenHash string) error {
	q := r.db.Rebind(`UPDATE refresh_tokens SET revoked = TRUE WHERE token_hash = $1`)
	_, err := r.db.Conn.Exec(q, tokenHash)
	return err
}

// --- Issuers ---

func (r *Repository) CreateIssuer(iss *models.Issuer) error {
	if iss.ID == "" {
		iss.ID = uuid.NewString()
	}
	q := r.db.Rebind(`INSERT INTO issuers (id, user_id, issuer_code, organization, public_key, encrypted_private_key, is_active) VALUES ($1, $2, $3, $4, $5, $6, $7)`)
	_, err := r.db.Conn.Exec(q, iss.ID, iss.UserID, iss.IssuerCode, iss.Organization, iss.PublicKey, iss.EncryptedPrivateKey, iss.IsActive)
	return err
}

func (r *Repository) ListIssuers() ([]models.Issuer, error) {
	rows, err := r.db.Conn.Query(`SELECT id, user_id, issuer_code, organization, public_key, is_active FROM issuers ORDER BY issuer_code ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []models.Issuer
	for rows.Next() {
		var iss models.Issuer
		if err := rows.Scan(&iss.ID, &iss.UserID, &iss.IssuerCode, &iss.Organization, &iss.PublicKey, &iss.IsActive); err != nil {
			return nil, err
		}
		list = append(list, iss)
	}
	return list, nil
}

func (r *Repository) FindIssuerByUserID(userID string) (*models.Issuer, error) {
	q := r.db.Rebind(`SELECT id, user_id, issuer_code, organization, public_key, encrypted_private_key, is_active FROM issuers WHERE user_id = $1`)
	var iss models.Issuer
	err := r.db.Conn.QueryRow(q, userID).Scan(&iss.ID, &iss.UserID, &iss.IssuerCode, &iss.Organization, &iss.PublicKey, &iss.EncryptedPrivateKey, &iss.IsActive)
	if err != nil {
		return nil, err
	}
	return &iss, nil
}

func (r *Repository) FindIssuerByID(id string) (*models.Issuer, error) {
	q := r.db.Rebind(`SELECT id, user_id, issuer_code, organization, public_key, encrypted_private_key, is_active FROM issuers WHERE id = $1`)
	var iss models.Issuer
	err := r.db.Conn.QueryRow(q, id).Scan(&iss.ID, &iss.UserID, &iss.IssuerCode, &iss.Organization, &iss.PublicKey, &iss.EncryptedPrivateKey, &iss.IsActive)
	if err != nil {
		return nil, err
	}
	return &iss, nil
}

func (r *Repository) DeactivateIssuer(id string) error {
	q := r.db.Rebind(`UPDATE issuers SET is_active = FALSE WHERE id = $1`)
	res, err := r.db.Conn.Exec(q, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// --- Certificates ---

func (r *Repository) CreateCertificate(c *models.Certificate) error {
	if c.ID == "" {
		c.ID = uuid.NewString()
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	q := r.db.Rebind(`INSERT INTO certificates (id, cert_code, issuer_id, holder_id, title, encrypted_payload, cert_hash, salt, status, issue_date, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`)
	_, err := r.db.Conn.Exec(q, c.ID, c.CertCode, c.IssuerID, c.HolderID, c.Title, c.EncryptedPayload, c.CertHash, c.Salt, c.Status, c.IssueDate.UTC().Format("2006-01-02"), c.CreatedAt)
	return err
}

func (r *Repository) UpdateCertificateStatus(id, status string) error {
	q := r.db.Rebind(`UPDATE certificates SET status = $1 WHERE id = $2`)
	_, err := r.db.Conn.Exec(q, status, id)
	return err
}

// TamperCertificateTitleForDemo simulates an insider SQL modification of certificate title (ST-01).
func (r *Repository) TamperCertificateTitleForDemo(certCode, newTitle string) error {
	q := r.db.Rebind(`UPDATE certificates SET title = $1 WHERE cert_code = $2`)
	res, err := r.db.Conn.Exec(q, newTitle, certCode)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (r *Repository) SaveBlockRef(ref *models.BlockRef) error {
	if ref.ID == "" {
		ref.ID = uuid.NewString()
	}
	q := r.db.Rebind(`INSERT INTO block_refs (id, cert_id, block_index, block_hash, tx_id) VALUES ($1, $2, $3, $4, $5)`)
	_, err := r.db.Conn.Exec(q, ref.ID, ref.CertID, ref.BlockIndex, ref.BlockHash, ref.TxID)
	return err
}

func (r *Repository) scanCertRow(scanner interface{ Scan(...any) error }) (*models.Certificate, error) {
	var c models.Certificate
	var issueDateStr string
	var blockIndex sql.NullInt64
	var blockHash, txID sql.NullString
	err := scanner.Scan(
		&c.ID, &c.CertCode, &c.IssuerID, &c.IssuerCode, &c.Organization,
		&c.HolderID, &c.Title, &c.EncryptedPayload, &c.CertHash, &c.Salt,
		&c.Status, &issueDateStr, &c.CreatedAt, &blockIndex, &blockHash, &txID,
	)
	if err != nil {
		return nil, err
	}
	parsedDate, err := time.Parse("2006-01-02", issueDateStr)
	if err != nil {
		return nil, fmt.Errorf("parse issue_date: %w", err)
	}
	c.IssueDate = parsedDate
	if blockIndex.Valid {
		idx := blockIndex.Int64
		c.BlockIndex = &idx
	}
	c.BlockHash = blockHash.String
	c.TxID = txID.String
	return &c, nil
}

const baseCertSelect = `
SELECT c.id, c.cert_code, c.issuer_id, i.issuer_code, i.organization,
       c.holder_id, c.title, c.encrypted_payload, c.cert_hash, c.salt,
       c.status, c.issue_date, c.created_at,
       br.block_index, br.block_hash, br.tx_id
FROM certificates c
JOIN issuers i ON i.id = c.issuer_id
LEFT JOIN block_refs br ON br.cert_id = c.id
`

func (r *Repository) FindCertificateByCode(certCode string) (*models.Certificate, error) {
	q := r.db.Rebind(baseCertSelect + ` WHERE c.cert_code = $1`)
	return r.scanCertRow(r.db.Conn.QueryRow(q, certCode))
}

func (r *Repository) FindCertificateByID(id string) (*models.Certificate, error) {
	q := r.db.Rebind(baseCertSelect + ` WHERE c.id = $1`)
	return r.scanCertRow(r.db.Conn.QueryRow(q, id))
}

func (r *Repository) ListCertificatesByIssuer(issuerID string) ([]models.Certificate, error) {
	q := r.db.Rebind(baseCertSelect + ` WHERE c.issuer_id = $1 ORDER BY c.created_at DESC`)
	return r.queryCertificates(q, issuerID)
}

func (r *Repository) ListCertificatesByHolder(holderID string) ([]models.Certificate, error) {
	q := r.db.Rebind(baseCertSelect + ` WHERE c.holder_id = $1 ORDER BY c.created_at DESC`)
	return r.queryCertificates(q, holderID)
}

func (r *Repository) ListAllCertificates() ([]models.Certificate, error) {
	return r.queryCertificates(baseCertSelect + ` ORDER BY c.created_at DESC`)
}

func (r *Repository) queryCertificates(query string, args ...any) ([]models.Certificate, error) {
	rows, err := r.db.Conn.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []models.Certificate
	for rows.Next() {
		c, err := r.scanCertRow(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *c)
	}
	return list, nil
}

func (r *Repository) CountCertificates() (int, error) {
	var count int
	err := r.db.Conn.QueryRow(`SELECT COUNT(*) FROM certificates`).Scan(&count)
	return count, err
}

// --- Audit Logs ---

func (r *Repository) CreateAuditLog(log *models.AuditLog) error {
	if log.ID == "" {
		log.ID = uuid.NewString()
	}
	if log.CreatedAt.IsZero() {
		log.CreatedAt = time.Now().UTC()
	}
	q := r.db.Rebind(`INSERT INTO audit_logs (id, user_id, action, details, ip_address, log_hash, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`)
	_, err := r.db.Conn.Exec(q, log.ID, log.UserID, log.Action, log.Details, log.IPAddress, log.LogHash, log.CreatedAt)
	return err
}

func (r *Repository) ListAuditLogs(limit int) ([]models.AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	q := r.db.Rebind(`SELECT id, user_id, action, details, ip_address, log_hash, created_at FROM audit_logs ORDER BY created_at DESC LIMIT $1`)
	rows, err := r.db.Conn.Query(q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var logs []models.AuditLog
	for rows.Next() {
		var l models.AuditLog
		var userID sql.NullString
		if err := rows.Scan(&l.ID, &userID, &l.Action, &l.Details, &l.IPAddress, &l.LogHash, &l.CreatedAt); err != nil {
			return nil, err
		}
		if userID.Valid {
			u := userID.String
			l.UserID = &u
		}
		logs = append(logs, l)
	}
	return logs, nil
}
