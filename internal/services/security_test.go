package services

import (
	"path/filepath"
	"testing"

	"sertichain/internal/blockchain"
	"sertichain/internal/repository"
)

func setupTestEnv(t *testing.T) (*AuthService, *CertService, *repository.Repository, *blockchain.Chain) {
	t.Helper()
	dir := t.TempDir()
	db, err := repository.OpenDB(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("OpenDB: %v", err)
	}
	t.Cleanup(func() { db.Conn.Close() })

	chain, err := blockchain.NewChain(filepath.Join(dir, "chain"))
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}
	repo := repository.NewRepository(db)
	audit := NewAuditService(repo)
	auth := NewAuthService(repo, audit, "test-jwt-secret")
	cert := NewCertService(repo, chain, audit, "test-master-secret")

	if err := cert.SeedDefaultData(); err != nil {
		t.Fatalf("SeedDefaultData: %v", err)
	}
	return auth, cert, repo, chain
}

// TC-01, TC-02, TC-03, TC-04, ST-01
func TestCertificateLifecycleAndTamperDetection(t *testing.T) {
	_, certSvc, repo, _ := setupTestEnv(t)

	issuerUser, err := repo.FindUserByEmail("issuer@unsoed.ac.id")
	if err != nil {
		t.Fatalf("find default issuer: %v", err)
	}

	// TC-01: Issue valid certificate
	issued, err := certSvc.IssueCertificate(issuerUser.ID, IssueCertificateInput{
		HolderEmail:      "aufa@student.unsoed.ac.id",
		HolderName:       "Aufa",
		HolderIdentifier: "H1D024042",
		Title:            "Sertifikat Pelatihan Keamanan Informasi",
		IssueDate:        "2026-11-25",
	}, "127.0.0.1")
	if err != nil {
		t.Fatalf("TC-01 failed: %v", err)
	}

	// TC-02: Verify authentic certificate
	res := certSvc.Verify(issued.CertCode)
	if res.Status != "VALID" || res.BlockchainProof == nil || !res.BlockchainProof.HashMatch || !res.BlockchainProof.ChainValid {
		t.Fatalf("TC-02 failed: expected VALID, got %+v", res)
	}
	if res.Certificate.HolderName != "A***" {
		t.Fatalf("NFR-11 masking failed: expected 'A***', got %q", res.Certificate.HolderName)
	}

	// TC-03: Verify unknown certificate
	resUnknown := certSvc.Verify("CERT-DOES-NOT-EXIST")
	if resUnknown.Status != "TIDAK_DITEMUKAN" {
		t.Fatalf("TC-03 failed: expected TIDAK_DITEMUKAN, got %s", resUnknown.Status)
	}

	// ST-01: Insider SQL tampering of certificate title
	if err := repo.TamperCertificateTitleForDemo(issued.CertCode, "Sertifikat Palsu"); err != nil {
		t.Fatalf("tamper db: %v", err)
	}
	resTampered := certSvc.Verify(issued.CertCode)
	if resTampered.Status != "DATA_TERMANIPULASI" {
		t.Fatalf("ST-01 failed: expected DATA_TERMANIPULASI, got %s", resTampered.Status)
	}

	// Restore title to test TC-04 revocation
	if err := repo.TamperCertificateTitleForDemo(issued.CertCode, "Sertifikat Pelatihan Keamanan Informasi"); err != nil {
		t.Fatal(err)
	}

	// TC-04: Revoke certificate and verify
	if _, err := certSvc.RevokeCertificate(issuerUser.ID, issued.ID, "Kesalahan data", "127.0.0.1"); err != nil {
		t.Fatalf("TC-04 revoke failed: %v", err)
	}
	resRevoked := certSvc.Verify(issued.CertCode)
	if resRevoked.Status != "DICABUT" {
		t.Fatalf("TC-04 failed: expected DICABUT, got %s", resRevoked.Status)
	}
}

// ST-07 & ST-09
func TestAuthSQLiAndBruteForceLockout(t *testing.T) {
	authSvc, certSvc, _, _ := setupTestEnv(t)

	// ST-07: SQL Injection payload on login & verify
	if _, err := authSvc.Login("' OR 1=1 --", "anything", "127.0.0.1"); err == nil {
		t.Fatal("ST-07 failed: SQLi login should fail")
	}
	if res := certSvc.Verify("' OR 1=1 --"); res.Status != "TIDAK_DITEMUKAN" {
		t.Fatalf("ST-07 failed: expected TIDAK_DITEMUKAN, got %s", res.Status)
	}

	// ST-09: Brute force lockout after 5 failed attempts
	for i := 0; i < MaxFailedAttempts; i++ {
		_, _ = authSvc.Login("aufa@student.unsoed.ac.id", "wrong-password", "10.0.0.5")
	}
	_, err := authSvc.Login("aufa@student.unsoed.ac.id", "Holder@SertiChain2026!", "10.0.0.5")
	if err == nil {
		t.Fatal("ST-09 failed: expected account to be locked out after 5 failed attempts")
	}
}
