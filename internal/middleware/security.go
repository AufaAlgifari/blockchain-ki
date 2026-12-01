package middleware

import (
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/limiter"

	"sertichain/internal/models"
	"sertichain/internal/services"
)

const CtxUserKey = "auth_user"

// SecurityHeaders adds OWASP-recommended HTTP security headers.
func SecurityHeaders() fiber.Handler {
	return func(c *fiber.Ctx) error {
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("X-Frame-Options", "DENY")
		c.Set("X-XSS-Protection", "1; mode=block")
		c.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self';")
		return c.Next()
	}
}

// PublicVerifyRateLimiter limits public verification requests per IP (NFR / DoS protection).
func PublicVerifyRateLimiter() fiber.Handler {
	return limiter.New(limiter.Config{
		Max:        60,
		Expiration: 1 * time.Minute,
		KeyGenerator: func(c *fiber.Ctx) string {
			return c.IP()
		},
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"status":  "error",
				"message": "Terlalu banyak permintaan verifikasi. Coba lagi sebentar.",
			})
		},
	})
}

// RequireAuth validates the Bearer JWT access token and attaches JWTClaims to Locals.
func RequireAuth(authSvc *services.AuthService) fiber.Handler {
	return func(c *fiber.Ctx) error {
		header := c.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"status":  "error",
				"message": "Token autentikasi tidak ditemukan",
			})
		}
		tokenStr := strings.TrimPrefix(header, "Bearer ")
		claims, err := authSvc.ParseAccessToken(tokenStr)
		if err != nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"status":  "error",
				"message": "Token tidak valid atau kedaluwarsa",
			})
		}
		c.Locals(CtxUserKey, claims)
		return c.Next()
	}
}

// RequireRole enforces Role-Based Access Control (RBAC).
func RequireRole(allowed ...models.Role) fiber.Handler {
	allowedSet := make(map[models.Role]bool, len(allowed))
	for _, r := range allowed {
		allowedSet[r] = true
	}
	return func(c *fiber.Ctx) error {
		claims, ok := c.Locals(CtxUserKey).(*services.JWTClaims)
		if !ok || !allowedSet[claims.Role] {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"status":  "error",
				"message": "Akses ditolak: role tidak memiliki izin",
			})
		}
		return c.Next()
	}
}
