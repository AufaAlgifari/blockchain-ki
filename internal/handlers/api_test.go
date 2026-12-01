package handlers_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gofiber/fiber/v2"

	"sertichain/internal/blockchain"
	"sertichain/internal/handlers"
	"sertichain/internal/middleware"
	"sertichain/internal/models"
	"sertichain/internal/repository"
	"sertichain/internal/services"
)

func setupTestApp(t *testing.T) *fiber.App {
	t.Helper()
	dir := t.TempDir()
	db, err := repository.OpenDB(filepath.Join(dir, "api_test.db"))
	if err != nil {
		t.Fatalf("OpenDB: %v", err)
	}
	t.Cleanup(func() { db.Conn.Close() })

	chain, err := blockchain.NewChain(filepath.Join(dir, "chain"))
	if err != nil {
		t.Fatalf("NewChain: %v", err)
	}

	repo := repository.NewRepository(db)
	auditSvc := services.NewAuditService(repo)
	authSvc := services.NewAuthService(repo, auditSvc, "test-jwt-secret")
	certSvc := services.NewCertService(repo, chain, auditSvc, "test-master-secret")
	if err := certSvc.SeedDefaultData(); err != nil {
		t.Fatalf("SeedDefaultData: %v", err)
	}

	h := handlers.NewHandler(authSvc, certSvc, auditSvc, repo, chain)

	app := fiber.New()
	app.Use(middleware.SecurityHeaders())
	api := app.Group("/api/v1")
	api.Post("/auth/login", h.Login)
	api.Get("/verify/:cert_code", h.VerifyCertificate)

	protected := api.Group("", middleware.RequireAuth(authSvc))
	protected.Post("/certificates", middleware.RequireRole(models.RoleIssuer), h.IssueCertificate)
	protected.Get("/certificates/:id", middleware.RequireRole(models.RoleSuperAdmin, models.RoleIssuer, models.RoleHolder), h.GetCertificate)
	protected.Get("/chain/validate", middleware.RequireRole(models.RoleSuperAdmin), h.ValidateChain)
	protected.Post("/demo/tamper", middleware.RequireRole(models.RoleSuperAdmin), h.DemoTamper)
	return app
}

func doJSON(t *testing.T, app *fiber.App, method, path, token string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	var parsed map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&parsed)
	return resp, parsed
}

// End-to-end API test covering TC-01, TC-02, TC-05 (RBAC), ST-01 (Tamper), ST-08 (IDOR)
func TestEndToEndAPIAndSecurity(t *testing.T) {
	app := setupTestApp(t)

	// 1. Login as Issuer
	resp, loginRes := doJSON(t, app, "POST", "/api/v1/auth/login", "", map[string]string{
		"email":    "issuer@unsoed.ac.id",
		"password": "Issuer@SertiChain2026!",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("issuer login status=%d", resp.StatusCode)
	}
	issuerTok := loginRes["data"].(map[string]any)["access_token"].(string)

	// 2. Login as Holder (Aufa) & register a second Holder (Budi) for IDOR test ST-08
	_, holderRes := doJSON(t, app, "POST", "/api/v1/auth/login", "", map[string]string{
		"email":    "aufa@student.unsoed.ac.id",
		"password": "Holder@SertiChain2026!",
	})
	holderTok := holderRes["data"].(map[string]any)["access_token"].(string)

	// TC-05: Holder tries to issue certificate -> 403 Forbidden
	respRBAC, _ := doJSON(t, app, "POST", "/api/v1/certificates", holderTok, map[string]string{
		"holder_email":      "aufa@student.unsoed.ac.id",
		"holder_name":       "Aufa",
		"holder_identifier": "H1D024042",
		"title":             "Fake Cert",
		"issue_date":        "2026-11-25",
	})
	if respRBAC.StatusCode != 403 {
		t.Fatalf("TC-05 failed: expected 403 Forbidden, got %d", respRBAC.StatusCode)
	}

	// TC-01: Issuer issues certificate for another student
	respIssue, issueRes := doJSON(t, app, "POST", "/api/v1/certificates", issuerTok, map[string]string{
		"holder_email":      "budi@student.unsoed.ac.id",
		"holder_name":       "Budi Santoso",
		"holder_identifier": "H1D024099",
		"title":             "Sertifikat Keamanan Informasi",
		"issue_date":        "2026-11-25",
	})
	if respIssue.StatusCode != 201 {
		t.Fatalf("TC-01 failed: status=%d body=%v", respIssue.StatusCode, issueRes)
	}
	data := issueRes["data"].(map[string]any)
	certID := data["id"].(string)
	certCode := data["cert_code"].(string)

	// ST-08: Holder Aufa tries to access Budi's certificate -> 403 Forbidden (IDOR protection)
	respIDOR, _ := doJSON(t, app, "GET", "/api/v1/certificates/"+certID, holderTok, nil)
	if respIDOR.StatusCode != 403 {
		t.Fatalf("ST-08 failed: expected 403 Forbidden for IDOR, got %d", respIDOR.StatusCode)
	}

	// TC-02: Public verify -> VALID
	respVer1, ver1 := doJSON(t, app, "GET", "/api/v1/verify/"+certCode, "", nil)
	if respVer1.StatusCode != 200 || ver1["status"] != "VALID" {
		t.Fatalf("TC-02 failed: %v", ver1)
	}

	// Login as Super Admin & run ST-01 DB Tamper Demo
	_, adminRes := doJSON(t, app, "POST", "/api/v1/auth/login", "", map[string]string{
		"email":    "admin@sertichain.ac.id",
		"password": "Admin@SertiChain2026!",
	})
	adminTok := adminRes["data"].(map[string]any)["access_token"].(string)

	respTamper, _ := doJSON(t, app, "POST", "/api/v1/demo/tamper", adminTok, map[string]string{
		"target":    "db",
		"cert_code": certCode,
	})
	if respTamper.StatusCode != 200 {
		t.Fatalf("tamper demo failed: %d", respTamper.StatusCode)
	}

	// Verify after tamper -> DATA_TERMANIPULASI
	_, ver2 := doJSON(t, app, "GET", "/api/v1/verify/"+certCode, "", nil)
	if ver2["status"] != "DATA_TERMANIPULASI" {
		t.Fatalf("ST-01 failed: expected DATA_TERMANIPULASI, got %v", ver2["status"])
	}

	// Validate chain -> valid: true
	_, valRes := doJSON(t, app, "GET", "/api/v1/chain/validate", adminTok, nil)
	if valRes["data"].(map[string]any)["valid"] != true {
		t.Fatalf("expected valid chain: %v", valRes)
	}
}
