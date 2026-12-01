# SertiChain — Sistem Verifikasi Sertifikat Digital Anti-Pemalsuan Berbasis Blockchain

Implementasi lengkap tugas mata kuliah **Keamanan Informasi** sesuai dokumen `Spesifikasi_Sistem_SertiChain.md`.

## Fitur Utama & Keamanan

- **Custom Permissioned Blockchain (Proof of Authority / PoA)**:
  - Hash chain SHA-256, Merkle Tree + Merkle Proof (`GET /api/v1/chain/proof/:tx_id`)
  - Tanda tangan digital **ECDSA P-256** pada setiap transaksi (`ISSUE`, `REVOKE`, `REGISTER_ISSUER`) dan blok
  - Simulasi **3 Authority Nodes** dengan pemilihan leader round-robin dan voting quorum (> 50%)
  - Penyimpanan append-only tereplikasi (`node1_chain.jsonl`, `node2_chain.jsonl`, `node3_chain.jsonl`)
- **Hybrid On-Chain / Off-Chain**:
  - On-chain hanya menyimpan `cert_hash`, `holder_ref` (salted SHA-256), `issuer_id`, `timestamp`, dan signature
  - Off-chain (SQLite / PostgreSQL 16) menyimpan payload terenkripsi **AES-256-GCM** dan private key penerbit terenkripsi
- **Keamanan Aplikasi**:
  - Password hashing `bcrypt` (cost 12), JWT access token (15 menit) + refresh token (7 hari, revocable)
  - Brute-force lockout / exponential backoff pada login & rate limiting pada verifikasi publik
  - RBAC (`SUPER_ADMIN`, `ISSUER`, `HOLDER`) & object-level authorization (anti-IDOR)
  - Audit log ter-hash (`log_hash`) & simulasi *tamper detection* (`ST-01` & `ST-02`)
  - Pembuatan sertifikat PDF dengan QR Code verifikasi

## Akun Demo Bawaan

| Role | Email | Password |
|---|---|---|
| Super Admin | `admin@sertichain.ac.id` | `Admin@SertiChain2026!` |
| Penerbit (UNSOED) | `issuer@unsoed.ac.id` | `Issuer@SertiChain2026!` |
| Holder (Aufa) | `aufa@student.unsoed.ac.id` | `Holder@SertiChain2026!` |

## Menjalankan Secara Lokal

### 1. Build Frontend (Vue.js 3 + Vite + Tailwind CSS)

```bash
cd web
npm install
npm run build
cd ..
```

### 2. Jalankan Backend Go (otomatis melayani API + Frontend di port 8080)

```bash
go run ./cmd/server
```

Buka browser: `http://localhost:8080`

### 3. Menjalankan Pengujian Unit & Keamanan

```bash
go test -v ./internal/...
```

### 4. (Opsional) Menggunakan PostgreSQL 16 via Docker

```bash
docker compose up -d
# lalu set DATABASE_URL=postgres://sertichain:sertichain_secret@localhost:5432/sertichain?sslmode=disable
```
