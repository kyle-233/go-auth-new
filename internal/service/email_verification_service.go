package service

import (
	"context"
	"errors"
	"time"

	"github.com/kyle-233/go-auth-new/config"
	"github.com/kyle-233/go-auth-new/internal/model"
	"github.com/kyle-233/go-auth-new/internal/repository"
	"github.com/kyle-233/go-auth-new/pkg/redis"
	"github.com/kyle-233/go-auth-new/pkg/utils"
	"gorm.io/gorm"
)

var (
	ErrEmailVerificationTokenInvalid = errors.New("invalid or expired verification token")
	ErrEmailAlreadyVerified          = errors.New("email already verified")
	ErrEmailVerificationNotFound     = errors.New("user not found")
	ErrInvalidEmailVerificationToken = errors.New(
		"invalid email verification token",
	)

	ErrEmailVerificationTokenExpired = errors.New(
		"email verification token expired",
	)

	ErrEmailVerificationTooFrequent = errors.New(
		"email verification email sent too frequently",
	)
)

type EmailVerificationService struct {
	emailVerificationRepo *repository.EmailVerificationRepository
	userRepo              *repository.UserRepository
	emailService          *EmailService
	emailRateLimitStore   *redis.EmailRateLimitStore
	cfg                   *config.Config
}

func NewEmailVerificationService(
	emailVerificationRepo *repository.EmailVerificationRepository,
	userRepo *repository.UserRepository,
	emailService *EmailService,
	emailRateLimitStore *redis.EmailRateLimitStore,
	cfg *config.Config,
) *EmailVerificationService {
	return &EmailVerificationService{
		emailVerificationRepo: emailVerificationRepo,
		userRepo:              userRepo,
		emailService:          emailService,
		emailRateLimitStore:   emailRateLimitStore,
		cfg:                   cfg,
	}
}

func (s *EmailVerificationService) SendVerificationEmail(
	userID uint,
) error {
	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return err
	}

	if user == nil {
		return ErrEmailVerificationNotFound
	}

	if user.EmailVerified {
		return ErrEmailAlreadyVerified
	}

	// 生成 Token 和 Hash
	token, tokenHash, err := utils.GenerateEmailVerificationToken()
	if err != nil {
		return err
	}

	now := time.Now()

	record := &model.EmailVerification{
		UserID:    user.ID,
		TokenHash: tokenHash,
		ExpiresAt: now.Add(s.cfg.EmailVerificationExpire),
	}

	// 删除旧的验证记录
	if err := s.emailVerificationRepo.DeleteByUserID(user.ID); err != nil {
		return err
	}

	// 保存新验证记录
	if err := s.emailVerificationRepo.Create(record); err != nil {
		return err
	}

	// 发送邮件
	if err := s.emailService.SendVerificationEmail(
		user.Email,
		token,
	); err != nil {
		// 邮件发送失败，删除刚创建的验证记录
		_ = s.emailVerificationRepo.DeleteByUserID(user.ID)
		return err
	}

	return nil
}

func (s *EmailVerificationService) VerifyEmail(
	token string,
) error {
	if token == "" {
		return ErrEmailVerificationTokenInvalid
	}

	// 计算 Token Hash
	tokenHash := utils.HashEmailVerificationToken(token)

	// 查询验证记录
	record, err := s.emailVerificationRepo.FindByTokenHash(tokenHash)
	if err != nil {
		return err
	}

	if record == nil {
		return ErrEmailVerificationTokenInvalid
	}

	now := time.Now()

	// 检查是否已经使用
	if record.UsedAt != nil {
		return ErrEmailVerificationTokenInvalid
	}

	// 检查是否过期
	if !record.ExpiresAt.After(now) {
		return ErrEmailVerificationTokenExpired
	}

	// 原子消费 Token，并更新用户邮箱状态
	if err := s.emailVerificationRepo.ConsumeAndVerify(
		record.ID,
		record.UserID,
		now,
	); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrEmailVerificationTokenInvalid
		}

		return err
	}

	return nil
}

func (s *EmailVerificationService) ResendVerificationEmail(
	ctx context.Context,
	email string,
) error {
	// 1. 查询用户
	user, err := s.userRepo.FindByEmail(email)
	if err != nil {
		return err
	}

	// 2. 用户不存在，统一返回成功
	if user == nil {
		return nil
	}

	// 3. 邮箱已验证，不需要发送
	if user.EmailVerified {
		return nil
	}

	// 4. 检查邮箱发送频率
	allowed, err := s.emailRateLimitStore.Allow(
		ctx,
		email,
		60*time.Second,
	)
	if err != nil {
		return err
	}

	if !allowed {
		return ErrEmailVerificationTooFrequent
	}

	// 5. 发送验证邮件
	return s.SendVerificationEmail(user.ID)
}
