package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/kyle-233/go-auth-new/config"
	"github.com/kyle-233/go-auth-new/internal/model"
	"github.com/kyle-233/go-auth-new/internal/repository"
	"github.com/kyle-233/go-auth-new/pkg/redis"
	"github.com/kyle-233/go-auth-new/pkg/utils"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

var (
	ErrPasswordResetTokenInvalid = errors.New(
		"invalid password reset token",
	)

	ErrPasswordResetTokenExpired = errors.New(
		"password reset token expired",
	)

	ErrPasswordTooShort = errors.New(
		"password must be at least 8 characters",
	)

	ErrPasswordConfirmationMismatch = errors.New(
		"password confirmation does not match",
	)

	ErrPasswordResetTooFrequent = errors.New("password reset request too frequent")
)

type PasswordResetService struct {
	passwordResetRepo      *repository.PasswordResetRepository
	userRepo               *repository.UserRepository
	emailService           *EmailService
	passwordResetRateLimit *redis.PasswordResetRateLimitStore
	refreshTokenStore      *redis.RefreshTokenStore
	cfg                    *config.Config
}

func NewPasswordResetService(
	passwordResetRepo *repository.PasswordResetRepository,
	userRepo *repository.UserRepository,
	emailService *EmailService,
	passwordResetRateLimit *redis.PasswordResetRateLimitStore,
	refreshTokenStore *redis.RefreshTokenStore,
	cfg *config.Config,
) *PasswordResetService {
	return &PasswordResetService{
		passwordResetRepo:      passwordResetRepo,
		userRepo:               userRepo,
		emailService:           emailService,
		passwordResetRateLimit: passwordResetRateLimit,
		refreshTokenStore:      refreshTokenStore,
		cfg:                    cfg,
	}
}

// RequestPasswordReset 申请密码重置
func (s *PasswordResetService) RequestPasswordReset(
	ctx context.Context,
	email string,
) error {
	email = strings.ToLower(strings.TrimSpace(email))

	if email == "" {
		return nil
	}

	// 1. Redis 限流：60 秒内只能请求一次
	allowed, err := s.passwordResetRateLimit.Allow(
		ctx,
		email,
		60*time.Second,
	)
	if err != nil {
		return err
	}

	if !allowed {
		return ErrPasswordResetTooFrequent
	}

	// 2. 查询用户
	user, err := s.userRepo.FindByEmail(email)
	if err != nil {
		return err
	}

	// 不暴露邮箱是否注册
	if user == nil {
		return nil
	}

	// 3. 生成重置 Token
	token, tokenHash, err := utils.GeneratePasswordResetToken()
	if err != nil {
		return err
	}

	now := time.Now()

	// 4. 创建新的重置记录
	record := &model.PasswordReset{
		UserID:    user.ID,
		TokenHash: tokenHash,
		ExpiresAt: now.Add(s.cfg.PasswordResetExpire),
	}

	// 5. 删除用户之前的重置记录
	// 原子替换用户密码重置记录
	if err := s.passwordResetRepo.ReplaceByUserID(
		user.ID,
		record,
	); err != nil {
		return err
	}

	// 6. 构建重置链接
	resetURL := fmt.Sprintf(
		"%s?token=%s",
		strings.TrimRight(s.cfg.PasswordResetURL, "?&"),
		url.QueryEscape(token),
	)

	body := fmt.Sprintf(
		"你好，\n\n请点击以下链接重置密码：\n%s\n\n链接有效期为 %s。\n如果不是你本人操作，请忽略此邮件。",
		resetURL,
		s.cfg.PasswordResetExpire,
	)

	// 7. 发送邮件
	if err := s.emailService.Send(
		user.Email,
		"Go Auth - 密码重置",
		body,
	); err != nil {
		// 发送失败时清理刚创建的重置记录
		_ = s.passwordResetRepo.DeleteByUserID(user.ID)
		return err
	}

	return nil
}

// ResetPassword 重置密码
func (s *PasswordResetService) ResetPassword(
	ctx context.Context,
	token string,
	newPassword string,
	confirmPassword string,
) error {
	// 1. 检查参数
	if token == "" {
		return ErrPasswordResetTokenInvalid
	}

	if len(newPassword) < 8 {
		return ErrPasswordTooShort
	}

	// bcrypt 最多支持 72 字节
	if len(newPassword) > 72 {
		return ErrPasswordTooLong
	}

	if newPassword != confirmPassword {
		return ErrPasswordConfirmationMismatch
	}

	// 2. Hash Token
	tokenHash := utils.HashPasswordResetToken(token)

	// 3. 查询 Token 记录
	record, err := s.passwordResetRepo.FindByTokenHash(tokenHash)
	if err != nil {
		return err
	}

	if record == nil {
		return ErrPasswordResetTokenInvalid
	}

	// 4. 检查 Token 是否使用
	if record.UsedAt != nil {
		return ErrPasswordResetTokenInvalid
	}

	// 5. 检查 Token 是否过期
	now := time.Now()

	if !record.ExpiresAt.After(now) {
		return ErrPasswordResetTokenExpired
	}

	// 6. bcrypt 加密新密码
	hashedPassword, err := bcrypt.GenerateFromPassword(
		[]byte(newPassword),
		bcrypt.DefaultCost,
	)
	if err != nil {
		return err
	}

	// 7. 原子消费 Token、更新密码、递增 TokenVersion、撤销 Session
	sessions, err := s.passwordResetRepo.ConsumeAndUpdatePassword(
		record.ID,
		record.UserID,
		string(hashedPassword),
		now,
	)

	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrPasswordResetTokenInvalid
		}

		return err
	}

	// 8. 清理 Redis 中所有 Session 的 Refresh Token
	sessionTTLs := buildSessionTTLs(sessions, time.Now())

	if err := s.refreshTokenStore.RevokeAll(
		ctx,
		record.UserID,
		sessionTTLs,
	); err != nil {
		log.Printf(
			"failed to revoke refresh tokens after password reset, userID=%d, error=%v",
			record.UserID,
			err,
		)
	}

	return nil
}
