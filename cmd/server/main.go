package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/joho/godotenv"

	"sertichain/internal/blockchain"
	"sertichain/internal/handlers"
	"sertichain/internal/middleware"
	"sertichain/internal/models"
	"sertichain/internal/repository"
	"sertichain/internal/services"
)

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	_ = godotenv.Load()

	port := getEnv("PORT", "8080")
	dsn := getEnv("DATABASE_URL", "./data/sertichain.db")
	chainDir := getEnv("CHAIN_DATA_DIR", "./data/chain")
	jwtSecret := getEnv("JWT_SECRET", "dev-sertichain-jwt-secret-change-in-production")
	masterSecret := getEnv("MASTER_KEY", "dev-sertichain-aes-master-key-change-in-production")
	corsOrigins := getEnv("CORS_ORIGINS", "http://localhost:5173,http://localhost:8080")

	if err := os.MkdirAll("./data", 0o750); err != nil {
		log.Fatalf("create data dir: %v", err)
	}

	db, err := repository.OpenDB(dsn)
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer db.Conn.Close()

	chain, err := blockchain.NewChain(chainDir)
	if err != nil {
		log.Fatalf("init blockchain: %v", err)
	}

	repo := repository.NewRepository(db)
	auditSvc := services.NewAuditService(repo)
	authSvc := services.NewAuthService(repo, auditSvc, jwtSecret)
	certSvc := services.NewCertService(repo, chain, auditSvc, masterSecret)

	if err := certSvc.SeedDefaultData(); err != nil {
		log.Printf("seed warning: %v", err)
	}

	h := handlers.NewHandler(authSvc, certSvc, auditSvc, repo, chain)

	app := fiber.New(fiber.Config{
		AppName: "SertiChain v1.0",
	})

	app.Use(middleware.SecurityHeaders())
	app.Use(cors.New(cors.Config{
		AllowOrigins: corsOrigins,
		AllowHeaders: "Origin, Content-Type, Accept, Authorization",
		AllowMethods: "GET, POST, PATCH, OPTIONS",
	}))

	api := app.Group("/api/v1")

	// Auth
	authGroup := api.Group("/auth")
	authGroup.Post("/register", h.Register)
	authGroup.Post("/login", h.Login)
	authGroup.Post("/refresh", h.Refresh)
	authGroup.Post("/logout", middleware.RequireAuth(authSvc), h.Logout)

	// Public verification
	api.Get("/verify/:cert_code", middleware.PublicVerifyRateLimiter(), h.VerifyCertificate)

	// Protected routes
	protected := api.Group("", middleware.RequireAuth(authSvc))

	// Issuers (SUPER_ADMIN)
	protected.Post("/issuers", middleware.RequireRole(models.RoleSuperAdmin), h.CreateIssuer)
	protected.Get("/issuers", middleware.RequireRole(models.RoleSuperAdmin), h.ListIssuers)
	protected.Patch("/issuers/:id/deactivate", middleware.RequireRole(models.RoleSuperAdmin), h.DeactivateIssuer)

	// Certificates
	protected.Post("/certificates", middleware.RequireRole(models.RoleIssuer), h.IssueCertificate)
	protected.Get("/certificates", middleware.RequireRole(models.RoleSuperAdmin, models.RoleIssuer, models.RoleHolder), h.ListCertificates)
	protected.Get("/certificates/:id", middleware.RequireRole(models.RoleSuperAdmin, models.RoleIssuer, models.RoleHolder), h.GetCertificate)
	protected.Post("/certificates/:id/revoke", middleware.RequireRole(models.RoleIssuer), h.RevokeCertificate)
	protected.Get("/certificates/:id/pdf", middleware.RequireRole(models.RoleSuperAdmin, models.RoleIssuer, models.RoleHolder), h.DownloadPDF)

	// Blockchain Explorer
	protected.Get("/chain", h.ChainSummary)
	protected.Get("/chain/blocks", h.ListBlocks)
	protected.Get("/chain/blocks/:index", h.GetBlock)
	protected.Get("/chain/validate", middleware.RequireRole(models.RoleSuperAdmin), h.ValidateChain)
	protected.Get("/chain/proof/:tx_id", h.GetMerkleProof)

	// Audit & Tamper Demo
	protected.Get("/audit-logs", middleware.RequireRole(models.RoleSuperAdmin), h.ListAuditLogs)
	protected.Post("/demo/tamper", middleware.RequireRole(models.RoleSuperAdmin), h.DemoTamper)

	// Serve built Vue.js frontend if present
	distDir := "./web/dist"
	if _, err := os.Stat(distDir); err == nil {
		app.Static("/", distDir)
		app.Get("/*", func(c *fiber.Ctx) error {
			return c.SendFile(filepath.Join(distDir, "index.html"))
		})
	}

	log.Printf("SertiChain server listening on :%s", port)
	log.Fatal(app.Listen(":" + port))
}
