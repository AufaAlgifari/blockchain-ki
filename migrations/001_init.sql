-- SertiChain PostgreSQL Off-Chain Schema

CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name          VARCHAR(120) NOT NULL,
    email         VARCHAR(160) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          VARCHAR(20) NOT NULL CHECK (role IN ('SUPER_ADMIN','ISSUER','HOLDER')),
    is_active     BOOLEAN DEFAULT TRUE,
    created_at    TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS issuers (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id               UUID REFERENCES users(id),
    issuer_code           VARCHAR(40) UNIQUE NOT NULL,
    organization          VARCHAR(160) NOT NULL,
    public_key            TEXT NOT NULL,
    encrypted_private_key TEXT NOT NULL,
    is_active             BOOLEAN DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS certificates (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cert_code         VARCHAR(40) UNIQUE NOT NULL,
    issuer_id         UUID REFERENCES issuers(id),
    holder_id         UUID REFERENCES users(id),
    title             VARCHAR(200) NOT NULL,
    encrypted_payload TEXT NOT NULL,
    cert_hash         CHAR(64) NOT NULL,
    salt              VARCHAR(64) NOT NULL,
    status            VARCHAR(15) DEFAULT 'PENDING'
                      CHECK (status IN ('PENDING','ISSUED','REVOKED')),
    issue_date        DATE NOT NULL,
    created_at        TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS block_refs (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cert_id     UUID REFERENCES certificates(id),
    block_index BIGINT NOT NULL,
    block_hash  CHAR(64) NOT NULL,
    tx_id       CHAR(64) NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID REFERENCES users(id),
    action     VARCHAR(80) NOT NULL,
    details    TEXT DEFAULT '',
    ip_address VARCHAR(64),
    log_hash   CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID REFERENCES users(id),
    token_hash CHAR(64) UNIQUE NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked    BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
