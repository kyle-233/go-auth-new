package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/kyle-233/go-auth-new/internal/model"
	"github.com/kyle-233/go-auth-new/internal/repository"
)

var (
	ErrInvalidAuditEmail   = errors.New("invalid audit email")
	ErrInvalidAuditEvent   = errors.New("invalid audit event")
	ErrInvalidLockDuration = errors.New("invalid lock duration")
)

type LoginAuditService struct {
	auditRepo *repository.LoginAuditRepository
}

type AdminLoginAuditFilter struct {
	Event     string
	IPAddress string
	EmailHash string
	StartTime *time.Time
	EndTime   *time.Time
}

func NewLoginAuditService(
	auditRepo *repository.LoginAuditRepository,
) *LoginAuditService {
	return &LoginAuditService{
		auditRepo: auditRepo,
	}
}

type LoginAuditInput struct {
	UserID       *uint
	Email        string
	Event        string
	IPAddress    string
	UserAgent    string
	DeviceName   string
	LockLevel    int
	LockDuration time.Duration
}

// Record 记录登录安全审计日志
func (s *LoginAuditService) Record(
	ctx context.Context,
	input LoginAuditInput,
) error {
	// 1. 标准化邮箱
	email := strings.ToLower(strings.TrimSpace(input.Email))
	if email == "" {
		return ErrInvalidAuditEmail
	}

	// 2. 验证事件类型
	if !isValidLoginAuditEvent(input.Event) {
		return ErrInvalidAuditEvent
	}

	// 3. 验证锁定信息
	if input.LockLevel < 0 || input.LockDuration < 0 {
		return ErrInvalidLockDuration
	}

	// 4. 计算邮箱 Hash
	emailHash := hashLoginEmail(email)

	// 5. 复制 UserID，避免保留外部指针
	var userID *uint
	if input.UserID != nil {
		id := *input.UserID
		userID = &id
	}

	// 6. 构建审计日志
	record := &model.LoginAuditLog{
		UserID:       userID,
		EmailHash:    emailHash,
		Event:        input.Event,
		IPAddress:    input.IPAddress,
		UserAgent:    input.UserAgent,
		DeviceName:   input.DeviceName,
		LockLevel:    input.LockLevel,
		LockDuration: int64(input.LockDuration.Seconds()),
	}

	// 7. 写入数据库
	return s.auditRepo.Create(ctx, record)
}

// hashLoginEmail 计算标准化邮箱的 SHA-256
func hashLoginEmail(email string) string {
	sum := sha256.Sum256([]byte(email))
	return hex.EncodeToString(sum[:])
}

// isValidLoginAuditEvent 检查审计事件是否合法
func isValidLoginAuditEvent(event string) bool {
	switch event {
	case model.LoginAuditSuccess,
		model.LoginAuditFailed,
		model.LoginAuditAccountLocked,
		model.LoginAuditIPLimited,
		model.LoginAuditRateLimitUnavailable:
		return true
	default:
		return false
	}
}

func (s *LoginAuditService) FindByUserID(
	ctx context.Context,
	userID uint,
	page int,
	pageSize int,
) ([]model.LoginAuditLog, int64, error) {
	if userID == 0 {
		return nil, 0, errors.New("invalid user ID")
	}

	if page < 1 {
		page = 1
	}

	if pageSize < 1 {
		pageSize = 20
	}

	if pageSize > 100 {
		pageSize = 100
	}

	return s.auditRepo.FindByUserID(
		ctx,
		userID,
		page,
		pageSize,
	)
}

func (s *LoginAuditService) FindAll(
	ctx context.Context,
	filter AdminLoginAuditFilter,
	page int,
	pageSize int,
) ([]model.LoginAuditLog, int64, error) {
	if page < 1 {
		page = 1
	}

	if pageSize < 1 {
		pageSize = 20
	}

	if pageSize > 100 {
		pageSize = 100
	}

	if filter.Event != "" && !isValidLoginAuditEvent(filter.Event) {
		return nil, 0, ErrInvalidAuditEvent
	}

	if filter.StartTime != nil &&
		filter.EndTime != nil &&
		filter.StartTime.After(*filter.EndTime) {
		return nil, 0, errors.New("invalid audit time range")
	}

	repoFilter := repository.LoginAuditFilter{
		Event:     filter.Event,
		IPAddress: filter.IPAddress,
		EmailHash: filter.EmailHash,
		StartTime: filter.StartTime,
		EndTime:   filter.EndTime,
	}

	return s.auditRepo.FindAll(
		ctx,
		repoFilter,
		page,
		pageSize,
	)
}

func (s *LoginAuditService) DeleteExpired(
	ctx context.Context,
	retention time.Duration,
) (int64, error) {
	if retention <= 0 {
		return 0, errors.New("invalid audit retention duration")
	}

	before := time.Now().Add(-retention)

	return s.auditRepo.DeleteExpired(ctx, before)
}
