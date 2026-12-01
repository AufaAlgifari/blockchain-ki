package services

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"
	"github.com/skip2/go-qrcode"
	"golang.org/x/crypto/bcrypt"

	"sertichain/internal/blockchain"
	"sertichain/internal/crypto"
	"sertichain/internal/models"
	"sertichain/internal/repository"
)

type CertService struct {
	repo      *repository.Repository
	chain     *blockchain.Chain
	audit     *AuditService
	masterKey []byte
}

func NewCertService(repo *repository.Repository, chain *blockchain.Chain, audit *AuditService, masterSecret string) *CertService {
	return &CertService{
		repo:      repo,
		chain:     chain,
		audit:     audit,
		masterKey: crypto.DeriveAESKey(masterSecret),
	}
}

// SeedDefaultData seeds Super Admin, default Issuer (UNSOED), and default Holder if not present.
func (s *CertService) SeedDefaultData() error {
	// 1. Super Admin
	if _, err := s.repo.FindUserByEmail("admin@sertichain.ac.id"); errors.Is(err, sql.ErrNoRows) {
		hash, _ := bcrypt.GenerateFromPassword([]byte("Admin@SertiChain2026!"), BcryptCost)
		_ = s.repo.CreateUser(&models.User{
			Name:         "Super Admin SertiChain",
			Email:        "admin@sertichain.ac.id",
			PasswordHash: string(hash),
			Role:         models.RoleSuperAdmin,
			IsActive:     true,
		})
	}

	// 2. Default Issuer (UNSOED)
	if _, err := s.repo.FindUserByEmail("issuer@unsoed.ac.id"); errors.Is(err, sql.ErrNoRows) {
		admin, _ := s.repo.FindUserByEmail("admin@sertichain.ac.id")
		adminID := ""
		if admin != nil {
			adminID = admin.ID
		}
		_, _ = s.RegisterIssuer(
			"Operator Akademik UNSOED",
			"issuer@unsoed.ac.id",
			"Issuer@SertiChain2026!",
			"ISS-UNSOED-001",
			"Universitas Jenderal Soedirman",
			adminID,
			"127.0.0.1",
		)
	}

	// 3. Default Holder (Aufa)
	if _, err := s.repo.FindUserByEmail("aufa@student.unsoed.ac.id"); errors.Is(err, sql.ErrNoRows) {
		hash, _ := bcrypt.GenerateFromPassword([]byte("Holder@SertiChain2026!"), BcryptCost)
		_ = s.repo.CreateUser(&models.User{
			Name:         "Aufa",
			Email:        "aufa@student.unsoed.ac.id",
			PasswordHash: string(hash),
			Role:         models.RoleHolder,
			IsActive:     true,
		})
	}

	return nil
}

func (s *CertService) RegisterIssuer(name, email, password, issuerCode, organization, adminID, ip string) (*models.Issuer, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	issuerCode = strings.ToUpper(strings.TrimSpace(issuerCode))
	if name == "" || email == "" || len(password) < 8 || issuerCode == "" || organization == "" {
		return nil, fmt.Errorf("semua field penerbit wajib diisi (password min 8 karakter)")
	}

	if _, err := s.repo.FindUserByEmail(email); err == nil {
		return nil, fmt.Errorf("email penerbit sudah terdaftar")
	}

	passHash, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	if err != nil {
		return nil, err
	}

	priv, err := crypto.GenerateECDSAKeyPair()
	if err != nil {
		return nil, err
	}
	pubHex, err := crypto.EncodePublicKeyHex(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	privHex, err := crypto.EncodePrivateKeyHex(priv)
	if err != nil {
		return nil, err
	}
	encPriv, err := crypto.EncryptAESGCM(s.masterKey, []byte(privHex))
	if err != nil {
		return nil, err
	}

	// Record REGISTER_ISSUER transaction on blockchain signed by primary authority
	tx := blockchain.Transaction{
		Type:            blockchain.TxRegisterIssuer,
		CertID:          issuerCode, // carries issuer_code being registered
		IssuerID:        "SUPER_ADMIN",
		TargetPublicKey: pubHex,
		Timestamp:       time.Now().UTC(),
	}
	if err := tx.Sign(s.chain.AdminAuthority().PrivateKey); err != nil {
		return nil, err
	}
	if _, err := s.chain.SubmitTransactions([]blockchain.Transaction{tx}); err != nil {
		return nil, fmt.Errorf("blockchain register issuer: %w", err)
	}

	user := &models.User{
		Name:         name,
		Email:        email,
		PasswordHash: string(passHash),
		Role:         models.RoleIssuer,
		IsActive:     true,
	}
	if err := s.repo.CreateUser(user); err != nil {
		return nil, err
	}

	issuer := &models.Issuer{
		UserID:              user.ID,
		IssuerCode:          issuerCode,
		Organization:        organization,
		PublicKey:           pubHex,
		EncryptedPrivateKey: encPriv,
		IsActive:            true,
	}
	if err := s.repo.CreateIssuer(issuer); err != nil {
		return nil, err
	}

	var actor *string
	if adminID != "" {
		actor = &adminID
	}
	s.audit.Log(actor, "ISSUER_REGISTERED", fmt.Sprintf("Issuer %s (%s) registered on-chain", issuerCode, organization), ip)
	return issuer, nil
}

type IssueCertificateInput struct {
	HolderEmail      string `json:"holder_email"`
	HolderName       string `json:"holder_name"`
	HolderIdentifier string `json:"holder_identifier"`
	Title            string `json:"title"`
	IssueDate        string `json:"issue_date"`
}

func (s *CertService) IssueCertificate(issuerUserID string, in IssueCertificateInput, ip string) (*models.Certificate, error) {
	in.HolderEmail = strings.ToLower(strings.TrimSpace(in.HolderEmail))
	in.HolderName = strings.TrimSpace(in.HolderName)
	in.HolderIdentifier = strings.TrimSpace(in.HolderIdentifier)
	in.Title = strings.TrimSpace(in.Title)

	if in.HolderEmail == "" || in.HolderName == "" || in.HolderIdentifier == "" || in.Title == "" || in.IssueDate == "" {
		return nil, fmt.Errorf("semua field sertifikat wajib diisi")
	}

	issueDate, err := time.Parse("2006-01-02", in.IssueDate)
	if err != nil {
		return nil, fmt.Errorf("format issue_date harus YYYY-MM-DD")
	}

	issuer, err := s.repo.FindIssuerByUserID(issuerUserID)
	if err != nil {
		return nil, fmt.Errorf("akun penerbit tidak ditemukan")
	}
	if !issuer.IsActive {
		return nil, fmt.Errorf("penerbit telah dinonaktifkan")
	}

	// Find or create holder account
	holder, err := s.repo.FindUserByEmail(in.HolderEmail)
	if errors.Is(err, sql.ErrNoRows) {
		tempPass, _ := crypto.GenerateSalt()
		passHash, _ := bcrypt.GenerateFromPassword([]byte(tempPass), BcryptCost)
		holder = &models.User{
			Name:         in.HolderName,
			Email:        in.HolderEmail,
			PasswordHash: string(passHash),
			Role:         models.RoleHolder,
			IsActive:     true,
		}
		if err := s.repo.CreateUser(holder); err != nil {
			return nil, fmt.Errorf("create holder: %w", err)
		}
	} else if err != nil {
		return nil, err
	}

	count, _ := s.repo.CountCertificates()
	salt, err := crypto.GenerateSalt()
	if err != nil {
		return nil, err
	}
	certCode := fmt.Sprintf("CERT-%d-%06d-%s", time.Now().UTC().Year(), count+1, strings.ToUpper(salt[:4]))

	certHash := crypto.ComputeCertHash(certCode, in.HolderName, in.HolderIdentifier, in.Title, issueDate, issuer.IssuerCode, salt)
	holderRef := crypto.ComputeHolderRef(in.HolderIdentifier, salt)

	payload := models.CertificatePayload{
		HolderName:       in.HolderName,
		HolderIdentifier: in.HolderIdentifier,
		HolderEmail:      in.HolderEmail,
	}
	payloadBytes, _ := json.Marshal(payload)
	encPayload, err := crypto.EncryptAESGCM(s.masterKey, payloadBytes)
	if err != nil {
		return nil, err
	}

	// Decrypt issuer private key in memory only for signing
	privHexBytes, err := crypto.DecryptAESGCM(s.masterKey, issuer.EncryptedPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt issuer key: %w", err)
	}
	privKey, err := crypto.DecodePrivateKeyHex(string(privHexBytes))
	if err != nil {
		return nil, fmt.Errorf("decode issuer key: %w", err)
	}

	tx := blockchain.Transaction{
		Type:      blockchain.TxIssue,
		CertID:    certCode,
		CertHash:  certHash,
		IssuerID:  issuer.IssuerCode,
		HolderRef: holderRef,
		Timestamp: time.Now().UTC(),
	}
	if err := tx.Sign(privKey); err != nil {
		return nil, err
	}

	block, err := s.chain.SubmitTransactions([]blockchain.Transaction{tx})
	if err != nil {
		return nil, fmt.Errorf("blockchain commit failed: %w", err)
	}

	cert := &models.Certificate{
		CertCode:         certCode,
		IssuerID:         issuer.ID,
		IssuerCode:       issuer.IssuerCode,
		Organization:     issuer.Organization,
		HolderID:         holder.ID,
		Title:            in.Title,
		EncryptedPayload: encPayload,
		Payload:          &payload,
		CertHash:         certHash,
		Salt:             salt,
		Status:           "ISSUED",
		IssueDate:        issueDate,
	}
	if err := s.repo.CreateCertificate(cert); err != nil {
		return nil, err
	}

	idx := int64(block.Index)
	if err := s.repo.SaveBlockRef(&models.BlockRef{
		CertID:     cert.ID,
		BlockIndex: idx,
		BlockHash:  block.Hash,
		TxID:       tx.ID,
	}); err != nil {
		return nil, err
	}
	cert.BlockIndex = &idx
	cert.BlockHash = block.Hash
	cert.TxID = tx.ID

	s.audit.Log(&issuerUserID, "CERT_ISSUED", fmt.Sprintf("Issued %s on block #%d", certCode, block.Index), ip)
	return cert, nil
}

func (s *CertService) RevokeCertificate(issuerUserID, certID, reason, ip string) (*models.Certificate, error) {
	issuer, err := s.repo.FindIssuerByUserID(issuerUserID)
	if err != nil {
		return nil, fmt.Errorf("akun penerbit tidak ditemukan")
	}
	cert, err := s.repo.FindCertificateByID(certID)
	if err != nil {
		return nil, fmt.Errorf("sertifikat tidak ditemukan")
	}
	if cert.IssuerID != issuer.ID {
		return nil, fmt.Errorf("forbidden: anda bukan penerbit sertifikat ini")
	}
	if cert.Status == "REVOKED" {
		return nil, fmt.Errorf("sertifikat sudah dicabut sebelumnya")
	}

	privHexBytes, err := crypto.DecryptAESGCM(s.masterKey, issuer.EncryptedPrivateKey)
	if err != nil {
		return nil, err
	}
	privKey, err := crypto.DecodePrivateKeyHex(string(privHexBytes))
	if err != nil {
		return nil, err
	}

	reasonHash := crypto.SHA256Hex([]byte(strings.TrimSpace(reason)))
	tx := blockchain.Transaction{
		Type:       blockchain.TxRevoke,
		CertID:     cert.CertCode,
		IssuerID:   issuer.IssuerCode,
		ReasonHash: reasonHash,
		Timestamp:  time.Now().UTC(),
	}
	if err := tx.Sign(privKey); err != nil {
		return nil, err
	}
	if _, err := s.chain.SubmitTransactions([]blockchain.Transaction{tx}); err != nil {
		return nil, fmt.Errorf("blockchain revoke failed: %w", err)
	}

	if err := s.repo.UpdateCertificateStatus(cert.ID, "REVOKED"); err != nil {
		return nil, err
	}
	cert.Status = "REVOKED"
	s.audit.Log(&issuerUserID, "CERT_REVOKED", fmt.Sprintf("Revoked %s: %s", cert.CertCode, reason), ip)
	return cert, nil
}

type VerifyResult struct {
	Status          string              `json:"status"`
	Message         string              `json:"message"`
	Certificate     *VerifiedCertView   `json:"certificate,omitempty"`
	BlockchainProof *VerifyBlockProof   `json:"blockchain_proof,omitempty"`
}

type VerifiedCertView struct {
	CertCode   string `json:"cert_code"`
	HolderName string `json:"holder_name"`
	Title      string `json:"title"`
	Issuer     string `json:"issuer"`
	IssueDate  string `json:"issue_date"`
}

type VerifyBlockProof struct {
	BlockIndex uint64 `json:"block_index"`
	BlockHash  string `json:"block_hash"`
	TxID       string `json:"tx_id"`
	Timestamp  string `json:"timestamp"`
	HashMatch  bool   `json:"hash_match"`
	ChainValid bool   `json:"chain_valid"`
}

func (s *CertService) Verify(certCode string) VerifyResult {
	cert, err := s.repo.FindCertificateByCode(strings.TrimSpace(certCode))
	if err != nil {
		return VerifyResult{
			Status:  "TIDAK_DITEMUKAN",
			Message: "Kode sertifikat tidak ditemukan dalam sistem.",
		}
	}

	payload, err := s.DecryptPayload(cert.EncryptedPayload)
	if err != nil {
		return VerifyResult{
			Status:  "DATA_TERMANIPULASI",
			Message: "Gagal mendekripsi payload sertifikat (data korup/termanipulasi).",
		}
	}

	recomputed := crypto.ComputeCertHash(
		cert.CertCode,
		payload.HolderName,
		payload.HolderIdentifier,
		cert.Title,
		cert.IssueDate,
		cert.IssuerCode,
		cert.Salt,
	)

	tx, block, found := s.chain.FindIssueTx(cert.CertCode)
	if !found {
		return VerifyResult{
			Status:  "TIDAK_TERCATAT_DI_BLOCKCHAIN",
			Message: "Data ditemukan di database namun tidak tercatat pada blockchain.",
		}
	}

	certView := &VerifiedCertView{
		CertCode:   cert.CertCode,
		HolderName: maskName(payload.HolderName),
		Title:      cert.Title,
		Issuer:     cert.Organization,
		IssueDate:  cert.IssueDate.Format("2006-01-02"),
	}

	hashMatch := recomputed == tx.CertHash
	if !hashMatch {
		return VerifyResult{
			Status:      "DATA_TERMANIPULASI",
			Message:     "Hash data off-chain tidak cocok dengan hash yang tercatat di blockchain!",
			Certificate: certView,
			BlockchainProof: &VerifyBlockProof{
				BlockIndex: block.Index,
				BlockHash:  block.Hash,
				TxID:       tx.ID,
				Timestamp:  block.Timestamp.Format(time.RFC3339),
				HashMatch:  false,
				ChainValid: s.chain.Validate().Valid,
			},
		}
	}

	report := s.chain.Validate()
	revoked, _ := s.chain.IsRevoked(cert.CertCode)
	if revoked {
		return VerifyResult{
			Status:      "DICABUT",
			Message:     "Sertifikat ini telah resmi dicabut oleh penerbit.",
			Certificate: certView,
			BlockchainProof: &VerifyBlockProof{
				BlockIndex: block.Index,
				BlockHash:  block.Hash,
				TxID:       tx.ID,
				Timestamp:  block.Timestamp.Format(time.RFC3339),
				HashMatch:  true,
				ChainValid: report.Valid,
			},
		}
	}

	if !report.Valid {
		return VerifyResult{
			Status:      "PERINGATAN_INTEGRITAS_CHAIN",
			Message:     fmt.Sprintf("Peringatan: integritas rantai blok terganggu (%s).", report.ErrorMessage),
			Certificate: certView,
			BlockchainProof: &VerifyBlockProof{
				BlockIndex: block.Index,
				BlockHash:  block.Hash,
				TxID:       tx.ID,
				Timestamp:  block.Timestamp.Format(time.RFC3339),
				HashMatch:  true,
				ChainValid: false,
			},
		}
	}

	return VerifyResult{
		Status:      "VALID",
		Message:     "Sertifikat asli, integritas terverifikasi pada blockchain.",
		Certificate: certView,
		BlockchainProof: &VerifyBlockProof{
			BlockIndex: block.Index,
			BlockHash:  block.Hash,
			TxID:       tx.ID,
			Timestamp:  block.Timestamp.Format(time.RFC3339),
			HashMatch:  true,
			ChainValid: true,
		},
	}
}

func (s *CertService) DecryptPayload(enc string) (*models.CertificatePayload, error) {
	raw, err := crypto.DecryptAESGCM(s.masterKey, enc)
	if err != nil {
		return nil, err
	}
	var p models.CertificatePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *CertService) GeneratePDF(cert *models.Certificate, verifyURL string) ([]byte, error) {
	payload, err := s.DecryptPayload(cert.EncryptedPayload)
	if err != nil {
		return nil, err
	}

	qrPNG, err := qrcode.Encode(verifyURL, qrcode.Medium, 256)
	if err != nil {
		return nil, err
	}

	pdf := fpdf.New("L", "mm", "A4", "")
	pdf.AddPage()
	pdf.SetDrawColor(30, 64, 175)
	pdf.SetLineWidth(1.5)
	pdf.Rect(10, 10, 277, 190, "D")

	pdf.SetFont("Helvetica", "B", 26)
	pdf.SetTextColor(30, 58, 138)
	pdf.CellFormat(0, 22, "SERTIFIKAT DIGITAL", "", 1, "C", false, 0, "")

	pdf.SetFont("Helvetica", "", 12)
	pdf.SetTextColor(71, 85, 105)
	pdf.CellFormat(0, 8, fmt.Sprintf("Diterbitkan oleh %s (%s)", cert.Organization, cert.IssuerCode), "", 1, "C", false, 0, "")
	pdf.Ln(10)

	pdf.SetFont("Helvetica", "", 13)
	pdf.SetTextColor(15, 23, 42)
	pdf.CellFormat(0, 8, "Diberikan kepada:", "", 1, "C", false, 0, "")

	pdf.SetFont("Helvetica", "B", 24)
	pdf.CellFormat(0, 14, payload.HolderName, "", 1, "C", false, 0, "")

	pdf.SetFont("Helvetica", "", 11)
	pdf.CellFormat(0, 7, fmt.Sprintf("ID / NIM: %s", payload.HolderIdentifier), "", 1, "C", false, 0, "")
	pdf.Ln(6)

	pdf.SetFont("Helvetica", "B", 16)
	pdf.CellFormat(0, 10, cert.Title, "", 1, "C", false, 0, "")

	pdf.SetFont("Helvetica", "", 11)
	pdf.CellFormat(0, 8, fmt.Sprintf("Tanggal Terbit: %s  |  Kode: %s", cert.IssueDate.Format("2006-01-02"), cert.CertCode), "", 1, "C", false, 0, "")

	// Embed QR code
	opt := fpdf.ImageOptions{ImageType: "PNG", ReadDpi: true}
	pdf.RegisterImageOptionsReader("qr", opt, bytes.NewReader(qrPNG))
	pdf.ImageOptions("qr", 235, 142, 38, 38, false, opt, 0, "")

	pdf.SetXY(20, 165)
	pdf.SetFont("Helvetica", "", 9)
	pdf.SetTextColor(100, 116, 139)
	pdf.CellFormat(200, 6, fmt.Sprintf("SHA-256 Hash: %s", cert.CertHash), "", 1, "L", false, 0, "")
	pdf.SetX(20)
	pdf.CellFormat(200, 6, fmt.Sprintf("Verifikasi Publik: %s", verifyURL), "", 1, "L", false, 0, "")

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func maskName(name string) string {
	parts := strings.Fields(name)
	for i, p := range parts {
		runes := []rune(p)
		if len(runes) <= 1 {
			parts[i] = "*"
		} else {
			parts[i] = string(runes[0]) + "***"
		}
	}
	return strings.Join(parts, " ")
}
