package services

import (
	"fmt"
	"sync"
	"time"

	"sertichain/internal/crypto"
	"sertichain/internal/models"
	"sertichain/internal/repository"
)

type AuditService struct {
	repo     *repository.Repository
	mu       sync.Mutex
	lastHash string
}

func NewAuditService(repo *repository.Repository) *AuditService {
	return &AuditService{
		repo:     repo,
		lastHash: "0000000000000000000000000000000000000000000000000000000000000000",
	}
}

func (s *AuditService) Log(userID *string, action, details, ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	uid := ""
	if userID != nil {
		uid = *userID
	}
	payload := fmt.Sprintf("%s|%s|%s|%s|%s|%s",
		s.lastHash, uid, action, details, ip, now.Format(time.RFC3339Nano),
	)
	logHash := crypto.SHA256Hex([]byte(payload))
	s.lastHash = logHash

	_ = s.repo.CreateAuditLog(&models.AuditLog{
		UserID:    userID,
		Action:    action,
		Details:   details,
		IPAddress: ip,
		LogHash:   logHash,
		CreatedAt: now,
	})
}
