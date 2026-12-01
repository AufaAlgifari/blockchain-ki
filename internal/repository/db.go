package repository

import (
	"database/sql"
	"fmt"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

type DB struct {
	Conn     *sql.DB
	IsSQLite bool
}

// OpenDB connects to PostgreSQL (if dsn starts with postgres:// or postgresql://) or SQLite otherwise.
func OpenDB(dsn string) (*DB, error) {
	isSQLite := !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://")

	driver := "pgx"
	if isSQLite {
		driver = "sqlite"
		if dsn == "" {
			dsn = "./data/sertichain.db"
		}
	}

	conn, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("open db (%s): %w", driver, err)
	}
	if err := conn.Ping(); err != nil {
		return nil, fmt.Errorf("ping db (%s): %w", driver, err)
	}

	db := &DB{Conn: conn, IsSQLite: isSQLite}
	if err := db.migrate(); err != nil {
		return nil, err
	}
	return db, nil
}

// Rebind converts PostgreSQL $1, $2 placeholders to ? when running on SQLite.
func (d *DB) Rebind(query string) string {
	if !d.IsSQLite {
		return query
	}
	var b strings.Builder
	b.Grow(len(query))
	for i := 0; i < len(query); i++ {
		if query[i] == '$' && i+1 < len(query) && query[i+1] >= '0' && query[i+1] <= '9' {
			b.WriteByte('?')
			i++
			for i+1 < len(query) && query[i+1] >= '0' && query[i+1] <= '9' {
				i++
			}
		} else {
			b.WriteByte(query[i])
		}
	}
	return b.String()
}

func (d *DB) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			name VARCHAR(120) NOT NULL,
			email VARCHAR(160) UNIQUE NOT NULL,
			password_hash TEXT NOT NULL,
			role VARCHAR(20) NOT NULL CHECK (role IN ('SUPER_ADMIN','ISSUER','HOLDER')),
			is_active BOOLEAN DEFAULT TRUE,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS issuers (
			id TEXT PRIMARY KEY,
			user_id TEXT REFERENCES users(id),
			issuer_code VARCHAR(40) UNIQUE NOT NULL,
			organization VARCHAR(160) NOT NULL,
			public_key TEXT NOT NULL,
			encrypted_private_key TEXT NOT NULL,
			is_active BOOLEAN DEFAULT TRUE
		)`,
		`CREATE TABLE IF NOT EXISTS certificates (
			id TEXT PRIMARY KEY,
			cert_code VARCHAR(40) UNIQUE NOT NULL,
			issuer_id TEXT REFERENCES issuers(id),
			holder_id TEXT REFERENCES users(id),
			title VARCHAR(200) NOT NULL,
			encrypted_payload TEXT NOT NULL,
			cert_hash CHAR(64) NOT NULL,
			salt VARCHAR(64) NOT NULL,
			status VARCHAR(15) DEFAULT 'PENDING' CHECK (status IN ('PENDING','ISSUED','REVOKED')),
			issue_date VARCHAR(32) NOT NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS block_refs (
			id TEXT PRIMARY KEY,
			cert_id TEXT REFERENCES certificates(id),
			block_index BIGINT NOT NULL,
			block_hash CHAR(64) NOT NULL,
			tx_id CHAR(64) NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS audit_logs (
			id TEXT PRIMARY KEY,
			user_id TEXT REFERENCES users(id),
			action VARCHAR(80) NOT NULL,
			details TEXT DEFAULT '',
			ip_address VARCHAR(64),
			log_hash CHAR(64) NOT NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS refresh_tokens (
			id TEXT PRIMARY KEY,
			user_id TEXT REFERENCES users(id),
			token_hash CHAR(64) UNIQUE NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			revoked BOOLEAN DEFAULT FALSE,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
	}

	for _, s := range stmts {
		if _, err := d.Conn.Exec(s); err != nil {
			return fmt.Errorf("migrate statement: %w", err)
		}
	}
	return nil
}
