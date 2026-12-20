package service

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/google/uuid"
	"github.com/kyle-233/go-auth-new/config"
	"github.com/kyle-233/go-auth-new/internal/dto"
	"github.com/kyle-233/go-auth-new/internal/model"
	"github.com/kyle-233/go-auth-new/internal/repository"
	"github.com/kyle-233/go-auth-new/pkg/redis"
	"gorm.io/gorm"
)

var (
	ErrSessionNotFound = errors.New("session not found")
	ErrSessionRevoked  = errors.New("session has been revoked")
	ErrSessionExpired  = errors.New("session has expired")
	ErrInvalidSession  = errors.New("invalid session")
)

type SessionService struct {
	sessionRepo       *repository.UserSessionRepository
	refreshTokenStore *redis.RefreshTokenStore
	cfg               *config.Config
}

func NewSessionService(
	sessionRepo *repository.UserSessionRepository,
	refreshTokenStore *redis.RefreshTokenStore,
	cfg *config.Config,
) *SessionService {
	return &SessionService{
		sessionRepo:       sessionRepo,
		refreshTokenStore: refreshTokenStore,
		cfg:               cfg,
	}
}

// 创建登录会话
func (s *SessionService) CreateSession(
	req dto.CreateSessionRequest,
) (*model.UserSession, error) {
	if req.UserID == 0 {
		return nil, ErrInvalidSession
	}

	now := time.Now()

	session := &model.UserSession{
		SessionID:    uuid.NewString(),
		UserID:       req.UserID,
		DeviceName:   req.DeviceName,
		UserAgent:    req.UserAgent,
		IPAddress:    req.IPAddress,
		LastActiveAt: now,
		ExpiresAt:    now.Add(s.cfg.JWTRefreshExpire),
	}

	if err := s.sessionRepo.Create(session); err != nil {
		return nil, err
	}

	return session, nil
}

// 验证 Session
func (s *SessionService) ValidateSession(
	sessionID string,
	userID uint,
) (*model.UserSession, error) {
	if sessionID == "" || userID == 0 {
		return nil, ErrInvalidSession
	}

	session, err := s.sessionRepo.FindBySessionID(sessionID)
	if err != nil {
		return nil, err
	}

	if session == nil {
		return nil, ErrSessionNotFound
	}

	if session.UserID != userID {
		return nil, ErrInvalidSession
	}

	if session.RevokedAt != nil {
		return nil, ErrSessionRevoked
	}

	if !session.ExpiresAt.After(time.Now()) {
		return nil, ErrSessionExpired
	}

	return session, nil
}

// 获取用户有效会话
func (s *SessionService) GetUserSessions(
	userID uint,
	currentSessionID string,
) ([]dto.SessionResponse, error) {
	if userID == 0 {
		return nil, ErrInvalidSession
	}

	sessions, err := s.sessionRepo.FindActiveByUserID(userID)
	if err != nil {
		return nil, err
	}

	result := make([]dto.SessionResponse, 0, len(sessions))

	for _, session := range sessions {
		result = append(result, dto.SessionResponse{
			SessionID:    session.SessionID,
			DeviceName:   session.DeviceName,
			IPAddress:    session.IPAddress,
			LastActiveAt: session.LastActiveAt,
			CreatedAt:    session.CreatedAt,
			ExpiresAt:    session.ExpiresAt,
			IsCurrent:    session.SessionID == currentSessionID,
		})
	}

	return result, nil
}

// 撤销指定 Session
// 撤销指定 Session
func (s *SessionService) RevokeSession(
	ctx context.Context,
	userID uint,
	sessionID string,
) error {
	if userID == 0 || sessionID == "" {
		return ErrInvalidSession
	}

	// 1. 先查询 Session，获取过期时间
	session, err := s.sessionRepo.FindBySessionID(sessionID)
	if err != nil {
		return err
	}

	if session == nil || session.UserID != userID {
		return ErrSessionNotFound
	}

	// 2. 保存 Session 剩余有效期
	sessionTTL := time.Until(session.ExpiresAt)

	// 3. 撤销 PostgreSQL Session
	// 已经撤销过的 Session 仍继续执行 Redis 清理，
	// 这样可以修复之前 Redis 清理失败的情况。
	if session.RevokedAt == nil {
		err = s.sessionRepo.Revoke(
			userID,
			sessionID,
			time.Now(),
		)

		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
	}

	// 4. 清理 Redis 中该 Session 的 Refresh Token
	// 同时设置 Session 撤销标记，阻止后续 Refresh。
	if sessionTTL > 0 {
		err = s.refreshTokenStore.RevokeSession(
			ctx,
			userID,
			sessionID,
			sessionTTL,
		)

		if err != nil {
			log.Printf(
				"revoke redis session failed, userID=%d, sessionID=%s, error=%v",
				userID,
				sessionID,
				err,
			)
		}
	}

	return nil
}

// 撤销当前 Session
func (s *SessionService) RevokeCurrentSession(
	ctx context.Context,
	userID uint,
	sessionID string,
) error {
	return s.RevokeSession(ctx, userID, sessionID)
}

// 撤销用户所有 Session
func (s *SessionService) RevokeAllSessions(
	ctx context.Context,
	userID uint,
) error {
	now := time.Now()

	// 1. PostgreSQL 事务：递增 TokenVersion + 撤销全部 Session
	sessions, err := s.sessionRepo.RevokeAllAndIncrementTokenVersion(
		ctx,
		userID,
		now,
	)
	if err != nil {
		return err
	}

	// 2. 构建 Session 对应的剩余 TTL
	sessionTTLs := buildSessionTTLs(sessions, now)

	// 3. Redis 清理
	if err := s.refreshTokenStore.RevokeAll(
		ctx,
		userID,
		sessionTTLs,
	); err != nil {
		log.Printf(
			"failed to revoke all refresh tokens for user %d: %v",
			userID,
			err,
		)

		// PostgreSQL 已经撤销 Session，不能把事务成功误判为失败。
		// 后续需要通过 Outbox / 重试机制补偿 Redis 清理。
	}

	return nil
}

func buildSessionTTLs(
	sessions []model.UserSession,
	now time.Time,
) map[string]time.Duration {
	result := make(map[string]time.Duration, len(sessions))

	for _, session := range sessions {
		ttl := session.ExpiresAt.Sub(now)

		if ttl > 0 {
			result[session.SessionID] = ttl
		}
	}

	return result
}
