package service

import (
	"context"
	"errors"
	"time"

	"github.com/kyle-233/go-auth-new/config"
	"github.com/kyle-233/go-auth-new/pkg/redis"
)

var (
	ErrLoginAccountLocked        = errors.New("login account is temporarily locked")
	ErrLoginIPLimited            = errors.New("login IP rate limit exceeded")
	ErrLoginRateLimitUnavailable = errors.New("login rate limit service unavailable")
)

type LoginRateLimitService struct {
	store *redis.LoginRateLimitStore
	cfg   *config.Config
}

func NewLoginRateLimitService(
	store *redis.LoginRateLimitStore,
	cfg *config.Config,
) *LoginRateLimitService {
	return &LoginRateLimitService{
		store: store,
		cfg:   cfg,
	}
}

// CheckLogin 检查账号锁定状态和 IP 限流。
func (s *LoginRateLimitService) CheckLogin(
	ctx context.Context,
	email string,
	ip string,
) error {
	// 1. 先检查 IP 限流
	allowed, err := s.store.CheckIPLimit(
		ctx,
		ip,
		s.cfg.LoginIPMaxAttempts,
		s.cfg.LoginIPWindow,
	)
	if err != nil {
		return errors.Join(ErrLoginRateLimitUnavailable, err)
	}

	if !allowed {
		return ErrLoginIPLimited
	}

	// 2. 检查账号是否锁定
	locked, _, err := s.store.IsLocked(ctx, email)
	if err != nil {
		return errors.Join(ErrLoginRateLimitUnavailable, err)
	}

	if locked {
		return ErrLoginAccountLocked
	}

	return nil
}

// RecordFailure 记录一次账号登录失败。
func (s *LoginRateLimitService) RecordFailure(
	ctx context.Context,
	email string,
) (bool, error) {
	locked, err := s.store.RecordFailure(
		ctx,
		email,
		s.cfg.LoginMaxFailures,
		s.cfg.LoginFailureWindow,
		s.cfg.LoginLockDuration,
		s.cfg.LoginMaxLockDuration,
		s.cfg.LoginLockLevelTTL,
	)
	if err != nil {
		return false, errors.Join(ErrLoginRateLimitUnavailable, err)
	}

	return locked, nil
}

// ResetFailures 清除账号失败记录。
func (s *LoginRateLimitService) ResetFailures(
	ctx context.Context,
	email string,
) error {
	if err := s.store.ResetFailures(ctx, email); err != nil {
		return errors.Join(ErrLoginRateLimitUnavailable, err)
	}

	return nil
}

// GetLockDuration 获取账号剩余锁定时间。
func (s *LoginRateLimitService) GetLockDuration(
	ctx context.Context,
	email string,
) (time.Duration, error) {
	locked, ttl, err := s.store.IsLocked(ctx, email)
	if err != nil {
		return 0, errors.Join(ErrLoginRateLimitUnavailable, err)
	}

	if !locked {
		return 0, nil
	}

	return ttl, nil
}

func (s *LoginRateLimitService) Validate() error {
	if s.store == nil {
		return errors.New("login rate limit store is nil")
	}

	if s.cfg == nil {
		return errors.New("login rate limit config is nil")
	}

	if s.cfg.LoginMaxFailures <= 0 {
		return errors.New("login max failures must be greater than zero")
	}

	if s.cfg.LoginFailureWindow <= 0 {
		return errors.New("login failure window must be greater than zero")
	}

	if s.cfg.LoginLockDuration <= 0 {
		return errors.New("login lock duration must be greater than zero")
	}

	if s.cfg.LoginMaxLockDuration < s.cfg.LoginLockDuration {
		return errors.New("maximum lock duration must be greater than or equal to base lock duration")
	}

	if s.cfg.LoginLockLevelTTL <= 0 {
		return errors.New("login lock level TTL must be greater than zero")
	}

	if s.cfg.LoginIPMaxAttempts <= 0 {
		return errors.New("login IP max attempts must be greater than zero")
	}

	if s.cfg.LoginIPWindow <= 0 {
		return errors.New("login IP window must be greater than zero")
	}

	return nil
}
