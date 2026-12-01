package handlers

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v2"

	"sertichain/internal/blockchain"
	"sertichain/internal/middleware"
	"sertichain/internal/models"
	"sertichain/internal/repository"
	"sertichain/internal/services"
)

type Handler struct {
	auth  *services.AuthService
	cert  *services.CertService
	audit *services.AuditService
	repo  *repository.Repository
	chain *blockchain.Chain
}

func NewHandler(auth *services.AuthService, cert *services.CertService, audit *services.AuditService, repo *repository.Repository, chain *blockchain.Chain) *Handler {
	return &Handler{
		auth:  auth,
		cert:  cert,
		audit: audit,
		repo:  repo,
		chain: chain,
	}
}

func currentUser(c *fiber.Ctx) *services.JWTClaims {
	u, _ := c.Locals(middleware.CtxUserKey).(*services.JWTClaims)
	return u
}

// --- Auth ---

func (h *Handler) Register(c *fiber.Ctx) error {
	var body struct {
		Name     string `json:"name"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := c.BodyParser(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": "Payload JSON tidak valid"})
	}
	u, err := h.auth.RegisterHolder(body.Name, body.Email, body.Password, c.IP())
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": err.Error()})
	}
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{"status": "success", "data": u})
}

func (h *Handler) Login(c *fiber.Ctx) error {
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := c.BodyParser(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": "Payload JSON tidak valid"})
	}
	tokens, err := h.auth.Login(body.Email, body.Password, c.IP())
	if err != nil {
		status := fiber.StatusUnauthorized
		if strings.Contains(err.Error(), "terlalu banyak") {
			status = fiber.StatusTooManyRequests
		}
		return c.Status(status).JSON(fiber.Map{"status": "error", "message": err.Error()})
	}
	return c.JSON(fiber.Map{"status": "success", "data": tokens})
}

func (h *Handler) Refresh(c *fiber.Ctx) error {
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := c.BodyParser(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": "Payload JSON tidak valid"})
	}
	tokens, err := h.auth.Refresh(body.RefreshToken, c.IP())
	if err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"status": "error", "message": err.Error()})
	}
	return c.JSON(fiber.Map{"status": "success", "data": tokens})
}

func (h *Handler) Logout(c *fiber.Ctx) error {
	var body struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = c.BodyParser(&body)
	u := currentUser(c)
	var uid *string
	if u != nil {
		uid = &u.UserID
	}
	_ = h.auth.Logout(body.RefreshToken, uid, c.IP())
	return c.JSON(fiber.Map{"status": "success", "message": "Logged out"})
}

// --- Issuers ---

func (h *Handler) CreateIssuer(c *fiber.Ctx) error {
	var body struct {
		Name         string `json:"name"`
		Email        string `json:"email"`
		Password     string `json:"password"`
		IssuerCode   string `json:"issuer_code"`
		Organization string `json:"organization"`
	}
	if err := c.BodyParser(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": "Payload JSON tidak valid"})
	}
	u := currentUser(c)
	iss, err := h.cert.RegisterIssuer(body.Name, body.Email, body.Password, body.IssuerCode, body.Organization, u.UserID, c.IP())
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": err.Error()})
	}
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{"status": "success", "data": iss})
}

func (h *Handler) ListIssuers(c *fiber.Ctx) error {
	list, err := h.repo.ListIssuers()
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"status": "error", "message": err.Error()})
	}
	return c.JSON(fiber.Map{"status": "success", "data": list})
}

func (h *Handler) DeactivateIssuer(c *fiber.Ctx) error {
	id := c.Params("id")
	if err := h.repo.DeactivateIssuer(id); err != nil {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"status": "error", "message": "Penerbit tidak ditemukan"})
	}
	u := currentUser(c)
	h.audit.Log(&u.UserID, "ISSUER_DEACTIVATED", fmt.Sprintf("Deactivated issuer %s", id), c.IP())
	return c.JSON(fiber.Map{"status": "success", "message": "Penerbit dinonaktifkan"})
}

// --- Certificates ---

func (h *Handler) IssueCertificate(c *fiber.Ctx) error {
	var body services.IssueCertificateInput
	if err := c.BodyParser(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": "Payload JSON tidak valid"})
	}
	u := currentUser(c)
	cert, err := h.cert.IssueCertificate(u.UserID, body, c.IP())
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": err.Error()})
	}
	verifyURL := fmt.Sprintf("%s/verify/%s", c.BaseURL(), cert.CertCode)
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{
		"status": "success",
		"data": fiber.Map{
			"id":          cert.ID,
			"cert_code":   cert.CertCode,
			"cert_hash":   cert.CertHash,
			"block_index": cert.BlockIndex,
			"block_hash":  cert.BlockHash,
			"tx_id":       cert.TxID,
			"verify_url":  verifyURL,
		},
	})
}

func (h *Handler) ListCertificates(c *fiber.Ctx) error {
	u := currentUser(c)
	var list []models.Certificate
	var err error

	switch u.Role {
	case models.RoleSuperAdmin:
		list, err = h.repo.ListAllCertificates()
	case models.RoleIssuer:
		iss, iErr := h.repo.FindIssuerByUserID(u.UserID)
		if iErr != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"status": "error", "message": "Penerbit tidak ditemukan"})
		}
		list, err = h.repo.ListCertificatesByIssuer(iss.ID)
	case models.RoleHolder:
		list, err = h.repo.ListCertificatesByHolder(u.UserID)
	}
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"status": "error", "message": err.Error()})
	}

	for i := range list {
		if p, pErr := h.cert.DecryptPayload(list[i].EncryptedPayload); pErr == nil {
			list[i].Payload = p
		}
	}
	return c.JSON(fiber.Map{"status": "success", "data": list})
}

func (h *Handler) authorizeCertAccess(c *fiber.Ctx, cert *models.Certificate) bool {
	u := currentUser(c)
	if u.Role == models.RoleSuperAdmin {
		return true
	}
	if u.Role == models.RoleHolder && cert.HolderID == u.UserID {
		return true
	}
	if u.Role == models.RoleIssuer {
		iss, err := h.repo.FindIssuerByUserID(u.UserID)
		if err == nil && iss.ID == cert.IssuerID {
			return true
		}
	}
	return false
}

func (h *Handler) GetCertificate(c *fiber.Ctx) error {
	cert, err := h.repo.FindCertificateByID(c.Params("id"))
	if err != nil {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"status": "error", "message": "Sertifikat tidak ditemukan"})
	}
	if !h.authorizeCertAccess(c, cert) {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"status": "error", "message": "Akses ditolak (IDOR protection)"})
	}
	if p, pErr := h.cert.DecryptPayload(cert.EncryptedPayload); pErr == nil {
		cert.Payload = p
	}
	return c.JSON(fiber.Map{"status": "success", "data": cert})
}

func (h *Handler) RevokeCertificate(c *fiber.Ctx) error {
	var body struct {
		Reason string `json:"reason"`
	}
	_ = c.BodyParser(&body)
	if strings.TrimSpace(body.Reason) == "" {
		body.Reason = "Dicabut oleh penerbit"
	}
	u := currentUser(c)
	cert, err := h.cert.RevokeCertificate(u.UserID, c.Params("id"), body.Reason, c.IP())
	if err != nil {
		status := fiber.StatusBadRequest
		if strings.Contains(err.Error(), "forbidden") {
			status = fiber.StatusForbidden
		}
		return c.Status(status).JSON(fiber.Map{"status": "error", "message": err.Error()})
	}
	return c.JSON(fiber.Map{"status": "success", "data": cert})
}

func (h *Handler) DownloadPDF(c *fiber.Ctx) error {
	cert, err := h.repo.FindCertificateByID(c.Params("id"))
	if err != nil {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"status": "error", "message": "Sertifikat tidak ditemukan"})
	}
	if !h.authorizeCertAccess(c, cert) {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"status": "error", "message": "Akses ditolak"})
	}
	verifyURL := fmt.Sprintf("%s/verify/%s", c.BaseURL(), cert.CertCode)
	pdfBytes, err := h.cert.GeneratePDF(cert, verifyURL)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"status": "error", "message": err.Error()})
	}
	c.Set("Content-Type", "application/pdf")
	c.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s.pdf", cert.CertCode))
	return c.Send(pdfBytes)
}

// --- Public Verify ---

func (h *Handler) VerifyCertificate(c *fiber.Ctx) error {
	code := c.Params("cert_code")
	res := h.cert.Verify(code)
	h.audit.Log(nil, "PUBLIC_VERIFY", fmt.Sprintf("Verified %s -> %s", code, res.Status), c.IP())
	return c.JSON(res)
}

// --- Blockchain Explorer ---

func (h *Handler) ChainSummary(c *fiber.Ctx) error {
	height, latestHash, txCount := h.chain.Summary()
	return c.JSON(fiber.Map{
		"status": "success",
		"data": fiber.Map{
			"height":      height,
			"block_count": height + 1,
			"latest_hash": latestHash,
			"tx_count":    txCount,
			"authorities": len(h.chain.Consensus.Nodes),
		},
	})
}

func (h *Handler) ListBlocks(c *fiber.Ctx) error {
	page, _ := strconv.Atoi(c.Query("page", "1"))
	limit, _ := strconv.Atoi(c.Query("limit", "20"))
	blocks, total := h.chain.ListBlocks(page, limit)
	return c.JSON(fiber.Map{
		"status": "success",
		"data": fiber.Map{
			"blocks": blocks,
			"total":  total,
			"page":   page,
			"limit":  limit,
		},
	})
}

func (h *Handler) GetBlock(c *fiber.Ctx) error {
	idx, err := strconv.ParseUint(c.Params("index"), 10, 64)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": "Index blok tidak valid"})
	}
	b, ok := h.chain.GetBlock(idx)
	if !ok {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"status": "error", "message": "Blok tidak ditemukan"})
	}
	return c.JSON(fiber.Map{"status": "success", "data": b})
}

func (h *Handler) ValidateChain(c *fiber.Ctx) error {
	report := h.chain.Validate()
	u := currentUser(c)
	h.audit.Log(&u.UserID, "CHAIN_VALIDATE", fmt.Sprintf("Valid=%v", report.Valid), c.IP())
	return c.JSON(fiber.Map{"status": "success", "data": report})
}

func (h *Handler) GetMerkleProof(c *fiber.Ctx) error {
	txID := c.Params("tx_id")
	blockIndex, merkleRoot, proof, ok := h.chain.GetMerkleProof(txID)
	if !ok {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"status": "error", "message": "Transaksi tidak ditemukan di blockchain"})
	}
	return c.JSON(fiber.Map{
		"status": "success",
		"data": fiber.Map{
			"tx_id":       txID,
			"block_index": blockIndex,
			"merkle_root": merkleRoot,
			"proof":       proof,
			"verified":    blockchain.VerifyMerkleProof(txID, merkleRoot, proof),
		},
	})
}

// --- Audit & Tamper Demo ---

func (h *Handler) ListAuditLogs(c *fiber.Ctx) error {
	logs, err := h.repo.ListAuditLogs(100)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"status": "error", "message": err.Error()})
	}
	return c.JSON(fiber.Map{"status": "success", "data": logs})
}

func (h *Handler) DemoTamper(c *fiber.Ctx) error {
	var body struct {
		Target     string `json:"target"`      // "db" or "block"
		CertCode   string `json:"cert_code"`   // for "db"
		NewTitle   string `json:"new_title"`   // for "db"
		BlockIndex uint64 `json:"block_index"` // for "block"
	}
	if err := c.BodyParser(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": "Payload JSON tidak valid"})
	}
	u := currentUser(c)

	switch body.Target {
	case "db":
		if body.CertCode == "" {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": "cert_code wajib diisi"})
		}
		if body.NewTitle == "" {
			body.NewTitle = "Sertifikat Palsu (Dimanipulasi via SQL)"
		}
		if err := h.repo.TamperCertificateTitleForDemo(body.CertCode, body.NewTitle); err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"status": "error", "message": "Sertifikat tidak ditemukan"})
		}
		h.audit.Log(&u.UserID, "DEMO_TAMPER_DB", fmt.Sprintf("Tampered DB title of %s", body.CertCode), c.IP())
		return c.JSON(fiber.Map{"status": "success", "message": fmt.Sprintf("Judul sertifikat %s diubah di database (simulasi ST-01). Silakan verifikasi ulang!", body.CertCode)})

	case "block":
		if err := h.chain.TamperBlockForDemo(body.BlockIndex, "deadbeef00000000000000000000000000000000000000000000000000000000"); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": err.Error()})
		}
		h.audit.Log(&u.UserID, "DEMO_TAMPER_BLOCK", fmt.Sprintf("Tampered block #%d", body.BlockIndex), c.IP())
		return c.JSON(fiber.Map{"status": "success", "message": fmt.Sprintf("Isi transaksi pada blok #%d dimanipulasi (simulasi ST-02). Jalankan Validasi Chain!", body.BlockIndex)})

	default:
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"status": "error", "message": "target harus 'db' atau 'block'"})
	}
}
