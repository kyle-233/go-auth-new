package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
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

	ErrEmailSameAsCurrent = errors.New(
		"new email is the same as current email",
	)

	ErrEmailAlreadyInUse = errors.New(
		"email is already in use",
	)
)

type EmailVerificationService struct {
	emailVerificationRepo *repository.EmailVerificationRepository
	userRepo              *repository.UserRepository
	emailService          *EmailService
	emailRateLimitStore   *redis.EmailRateLimitStore
	sessionService        *SessionService
	cfg                   *config.Config
}

func NewEmailVerificationService(
	emailVerificationRepo *repository.EmailVerificationRepository,
	userRepo *repository.UserRepository,
	emailService *EmailService,
	emailRateLimitStore *redis.EmailRateLimitStore,
	sessionService *SessionService,
	cfg *config.Config,
) *EmailVerificationService {
	return &EmailVerificationService{
		emailVerificationRepo: emailVerificationRepo,
		userRepo:              userRepo,
		emailService:          emailService,
		emailRateLimitStore:   emailRateLimitStore,
		sessionService:        sessionService,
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
		Email:     user.Email,
		Purpose:   model.EmailVerificationPurposeRegister,
		TokenHash: tokenHash,
		ExpiresAt: now.Add(s.cfg.EmailVerificationExpire),
	}

	// 删除旧的验证记录
	if err := s.emailVerificationRepo.DeleteByUserIDAndPurpose(
		user.ID,
		model.EmailVerificationPurposeRegister,
	); err != nil {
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
		_ = s.emailVerificationRepo.DeleteByUserIDAndPurpose(
			user.ID,
			model.EmailVerificationPurposeRegister,
		)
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

// SendEmailChangeVerification 发送更换邮箱验证邮件
func (s *EmailVerificationService) SendEmailChangeVerification(
	ctx context.Context,
	userID uint,
	newEmail string,
) error {
	// 1. 规范化邮箱
	newEmail = strings.ToLower(strings.TrimSpace(newEmail))

	if newEmail == "" {
		return errors.New("email is required")
	}

	// 2. 查询当前用户
	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return err
	}

	if user == nil {
		return ErrEmailVerificationNotFound
	}

	// 3. 新邮箱不能与当前邮箱相同
	if strings.EqualFold(user.Email, newEmail) {
		return ErrEmailSameAsCurrent
	}

	// 4. 检查新邮箱是否已经被其他用户使用
	existingUser, err := s.userRepo.FindByEmail(newEmail)
	if err != nil {
		return err
	}

	if existingUser != nil {
		return ErrEmailAlreadyInUse
	}

	// 5. Redis 限流
	allowed, err := s.emailRateLimitStore.Allow(
		ctx,
		newEmail,
		60*time.Second,
	)
	if err != nil {
		return err
	}

	if !allowed {
		return ErrEmailVerificationTooFrequent
	}

	// 6. 生成 Token 和 Hash
	token, tokenHash, err := utils.GenerateEmailVerificationToken()
	if err != nil {
		return err
	}

	now := time.Now()

	record := &model.EmailVerification{
		UserID:    user.ID,
		Email:     newEmail,
		Purpose:   model.EmailVerificationPurposeChange,
		TokenHash: tokenHash,
		ExpiresAt: now.Add(s.cfg.EmailVerificationExpire),
	}

	// 7. 删除当前用户之前的邮箱更换验证记录
	if err := s.emailVerificationRepo.DeleteByUserIDAndPurpose(
		user.ID,
		model.EmailVerificationPurposeChange,
	); err != nil {
		return err
	}

	// 8. 保存验证记录
	if err := s.emailVerificationRepo.Create(record); err != nil {
		return err
	}

	// 9. 向新邮箱发送验证邮件
	if err := s.emailService.SendVerificationEmail(
		newEmail,
		token,
	); err != nil {
		return err
	}

	return nil
}

// ConfirmEmailChange 确认更换邮箱
func (s *EmailVerificationService) ConfirmEmailChange(
	ctx context.Context,
	token string,
) error {
	// 1. 检查 Token
	if token == "" {
		return ErrEmailVerificationTokenInvalid
	}

	// 2. 计算 Token Hash
	tokenHash := utils.HashEmailVerificationToken(token)

	// 3. 查询验证记录
	record, err := s.emailVerificationRepo.FindByTokenHash(tokenHash)
	if err != nil {
		return err
	}

	if record == nil {
		return ErrEmailVerificationTokenInvalid
	}

	// 4. 检查 Token 用途
	if record.Purpose != model.EmailVerificationPurposeChange {
		return ErrEmailVerificationTokenInvalid
	}

	// 5. 检查是否已经使用
	if record.UsedAt != nil {
		return ErrEmailVerificationTokenInvalid
	}

	// 6. 检查是否过期
	now := time.Now()

	if !record.ExpiresAt.After(now) {
		return ErrEmailVerificationTokenExpired
	}

	// 7. 消费 Token，并更新用户邮箱
	err = s.emailVerificationRepo.ConsumeAndChangeEmail(
		record.ID,
		record.UserID,
		record.Email,
		now,
	)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrEmailVerificationTokenInvalid
		}

		if isEmailUniqueViolation(err) {
			return ErrEmailAlreadyInUse
		}

		return err
	}

	// 8. 撤销用户所有 Session 和 Refresh Token
	if err := s.sessionService.RevokeAllSessions(
		ctx,
		record.UserID,
	); err != nil {
		return err
	}

	return nil
}

// isEmailUniqueViolation 判断是否为 PostgreSQL 唯一索引冲突
func isEmailUniqueViolation(err error) bool {
	// 兼容 GORM TranslateError
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}

	// 兼容 PostgreSQL 原始错误
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}

	return false
}
