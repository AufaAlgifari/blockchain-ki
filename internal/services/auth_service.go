package services

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"sertichain/internal/crypto"
	"sertichain/internal/models"
	"sertichain/internal/repository"
)

const (
	BcryptCost         = 12
	AccessTokenTTL     = 15 * time.Minute
	RefreshTokenTTL    = 7 * 24 * time.Hour
	MaxFailedAttempts  = 5
	LockoutBaseSeconds = 30
)

type JWTClaims struct {
	UserID string      `json:"sub"`
	Email  string      `json:"email"`
	Name   string      `json:"name"`
	Role   models.Role `json:"role"`
	jwt.RegisteredClaims
}

type loginAttempt struct {
	Failures    int
	LockedUntil time.Time
}

type AuthService struct {
	repo      *repository.Repository
	audit     *AuditService
	jwtSecret []byte
	mu        sync.Mutex
	attempts  map[string]*loginAttempt
}

func NewAuthService(repo *repository.Repository, audit *AuditService, jwtSecret string) *AuthService {
	return &AuthService{
		repo:      repo,
		audit:     audit,
		jwtSecret: []byte(jwtSecret),
		attempts:  make(map[string]*loginAttempt),
	}
}

type AuthTokens struct {
	AccessToken  string       `json:"access_token"`
	RefreshToken string       `json:"refresh_token"`
	ExpiresIn    int          `json:"expires_in"`
	User         *models.User `json:"user"`
}

func (s *AuthService) RegisterHolder(name, email, password, ip string) (*models.User, error) {
	name = strings.TrimSpace(name)
	email = strings.ToLower(strings.TrimSpace(email))
	if name == "" || email == "" || len(password) < 8 {
		return nil, fmt.Errorf("nama, email valid, dan password minimal 8 karakter wajib diisi")
	}

	if _, err := s.repo.FindUserByEmail(email); err == nil {
		return nil, fmt.Errorf("email sudah terdaftar")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	u := &models.User{
		Name:         name,
		Email:        email,
		PasswordHash: string(hash),
		Role:         models.RoleHolder,
		IsActive:     true,
	}
	if err := s.repo.CreateUser(u); err != nil {
		return nil, fmt.Errorf("create user: %w", err)
	}

	s.audit.Log(&u.ID, "AUTH_REGISTER", fmt.Sprintf("Holder registered: %s", email), ip)
	return u, nil
}

func (s *AuthService) Login(email, password, ip string) (*AuthTokens, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	key := email + "|" + ip

	s.mu.Lock()
	att, exists := s.attempts[key]
	if exists && time.Now().Before(att.LockedUntil) {
		remaining := int(time.Until(att.LockedUntil).Seconds()) + 1
		s.mu.Unlock()
		return nil, fmt.Errorf("terlalu banyak percobaan login gagal; coba lagi dalam %d detik", remaining)
	}
	s.mu.Unlock()

	u, err := s.repo.FindUserByEmail(email)
	if err != nil {
		s.recordFailure(key)
		s.audit.Log(nil, "AUTH_LOGIN_FAILED", fmt.Sprintf("Unknown email: %s", email), ip)
		return nil, errors.New("email atau password salah")
	}
	if !u.IsActive {
		return nil, errors.New("akun dinonaktifkan")
	}

	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		s.recordFailure(key)
		s.audit.Log(&u.ID, "AUTH_LOGIN_FAILED", "Invalid password", ip)
		return nil, errors.New("email atau password salah")
	}

	s.clearFailures(key)

	access, err := s.generateAccessToken(u)
	if err != nil {
		return nil, err
	}
	refreshRaw, err := crypto.GenerateSalt()
	if err != nil {
		return nil, err
	}
	refreshHash := crypto.SHA256Hex([]byte(refreshRaw))
	if err := s.repo.SaveRefreshToken(u.ID, refreshHash, time.Now().UTC().Add(RefreshTokenTTL)); err != nil {
		return nil, err
	}

	s.audit.Log(&u.ID, "AUTH_LOGIN_SUCCESS", fmt.Sprintf("Role: %s", u.Role), ip)
	return &AuthTokens{
		AccessToken:  access,
		RefreshToken: refreshRaw,
		ExpiresIn:    int(AccessTokenTTL.Seconds()),
		User:         u,
	}, nil
}

func (s *AuthService) Refresh(refreshRaw, ip string) (*AuthTokens, error) {
	if refreshRaw == "" {
		return nil, errors.New("refresh token wajib diisi")
	}
	refreshHash := crypto.SHA256Hex([]byte(refreshRaw))
	userID, expiresAt, revoked, err := s.repo.FindRefreshToken(refreshHash)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("refresh token tidak valid")
		}
		return nil, err
	}
	if revoked || time.Now().UTC().After(expiresAt) {
		return nil, errors.New("refresh token kedaluwarsa atau telah dicabut")
	}

	u, err := s.repo.FindUserByID(userID)
	if err != nil || !u.IsActive {
		return nil, errors.New("akun tidak aktif")
	}

	access, err := s.generateAccessToken(u)
	if err != nil {
		return nil, err
	}
	s.audit.Log(&u.ID, "AUTH_REFRESH", "Access token refreshed", ip)
	return &AuthTokens{
		AccessToken:  access,
		RefreshToken: refreshRaw,
		ExpiresIn:    int(AccessTokenTTL.Seconds()),
		User:         u,
	}, nil
}

func (s *AuthService) Logout(refreshRaw string, userID *string, ip string) error {
	if refreshRaw != "" {
		refreshHash := crypto.SHA256Hex([]byte(refreshRaw))
		_ = s.repo.RevokeRefreshToken(refreshHash)
	}
	s.audit.Log(userID, "AUTH_LOGOUT", "User logged out", ip)
	return nil
}

func (s *AuthService) ParseAccessToken(tokenStr string) (*JWTClaims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &JWTClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return s.jwtSecret, nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := token.Claims.(*JWTClaims)
	if !ok || !token.Valid {
		return nil, errors.New("invalid token")
	}
	return claims, nil
}

func (s *AuthService) generateAccessToken(u *models.User) (string, error) {
	now := time.Now().UTC()
	claims := JWTClaims{
		UserID: u.ID,
		Email:  u.Email,
		Name:   u.Name,
		Role:   u.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   u.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(AccessTokenTTL)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(s.jwtSecret)
}

func (s *AuthService) recordFailure(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	att, ok := s.attempts[key]
	if !ok {
		att = &loginAttempt{}
		s.attempts[key] = att
	}
	att.Failures++
	if att.Failures >= MaxFailedAttempts {
		// Exponential backoff: 30s, 60s, 120s...
		mult := 1 << (att.Failures - MaxFailedAttempts)
		if mult > 16 {
			mult = 16
		}
		att.LockedUntil = time.Now().Add(time.Duration(LockoutBaseSeconds*mult) * time.Second)
	}
}

func (s *AuthService) clearFailures(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.attempts, key)
}
