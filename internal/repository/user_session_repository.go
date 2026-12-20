package repository

import (
	"context"
	"errors"
	"time"

	"github.com/kyle-233/go-auth-new/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type UserSessionRepository struct {
	db *gorm.DB
}

func NewUserSessionRepository(db *gorm.DB) *UserSessionRepository {
	return &UserSessionRepository{
		db: db,
	}
}

// 创建登录会话
func (r *UserSessionRepository) Create(session *model.UserSession) error {
	if session == nil {
		return errors.New("session cannot be nil")
	}

	return r.db.Create(session).Error
}

// 根据 SessionID 查询会话
func (r *UserSessionRepository) FindBySessionID(
	sessionID string,
) (*model.UserSession, error) {
	var session model.UserSession

	result := r.db.Where("session_id = ?", sessionID).First(&session)

	if errors.Is(result.Error, gorm.ErrRecordNotFound) {
		return nil, nil
	}

	if result.Error != nil {
		return nil, result.Error
	}

	return &session, nil
}

// 查询用户的所有会话
func (r *UserSessionRepository) FindByUserID(
	userID uint,
) ([]model.UserSession, error) {
	var sessions []model.UserSession

	err := r.db.
		Where("user_id = ?", userID).
		Order("created_at DESC").
		Find(&sessions).Error

	if err != nil {
		return nil, err
	}

	return sessions, nil
}

// 查询用户所有有效会话
func (r *UserSessionRepository) FindActiveByUserID(
	userID uint,
) ([]model.UserSession, error) {
	var sessions []model.UserSession

	err := r.db.
		Where("user_id = ?", userID).
		Where("revoked_at IS NULL").
		Where("expires_at > ?", time.Now()).
		Order("last_active_at DESC").
		Find(&sessions).Error

	if err != nil {
		return nil, err
	}

	return sessions, nil
}

// 更新最后活跃时间
// 更新 Session 最后活跃时间
func (r *UserSessionRepository) UpdateLastActive(
	sessionID string,
	activeAt time.Time,
) error {
	result := r.db.Model(&model.UserSession{}).
		Where("session_id = ? AND revoked_at IS NULL", sessionID).
		Update("last_active_at", activeAt)

	if result.Error != nil {
		return result.Error
	}

	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}

	return nil
}

// 撤销指定 Session
func (r *UserSessionRepository) Revoke(
	userID uint,
	sessionID string,
	revokedAt time.Time,
) error {
	result := r.db.Model(&model.UserSession{}).
		Where(
			"user_id = ? AND session_id = ? AND revoked_at IS NULL",
			userID,
			sessionID,
		).
		Update("revoked_at", revokedAt)

	if result.Error != nil {
		return result.Error
	}

	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}

	return nil
}

// 撤销用户所有 Session
func (r *UserSessionRepository) RevokeAll(
	userID uint,
	revokedAt time.Time,
) error {
	return r.db.
		Model(&model.UserSession{}).
		Where("user_id = ?", userID).
		Where("revoked_at IS NULL").
		Update("revoked_at", revokedAt).Error
}

// 删除过期 Session
func (r *UserSessionRepository) DeleteExpired() error {
	return r.db.
		Where("expires_at <= ?", time.Now()).
		Delete(&model.UserSession{}).Error
}

// 原子撤销用户所有 Session，并增加 TokenVersion
func (r *UserSessionRepository) RevokeAllAndIncrementTokenVersion(
	ctx context.Context,
	userID uint,
	revokedAt time.Time,
) ([]model.UserSession, error) {
	var sessions []model.UserSession

	err := r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// 1. 锁定用户记录
		var user model.User

		err := tx.
			Clauses(clause.Locking{Strength: "UPDATE"}).
			First(&user, userID).
			Error

		if err != nil {
			return err
		}

		// 2. 查询用户全部 Session，包括已撤销的 Session
		// 后续 Redis 清理需要这些 Session 的 ID 和过期时间
		if err := tx.
			Where("user_id = ?", userID).
			Order("created_at ASC").
			Find(&sessions).
			Error; err != nil {
			return err
		}

		// 3. 增加 TokenVersion
		result := tx.Model(&model.User{}).
			Where("id = ?", userID).
			UpdateColumn(
				"token_version",
				gorm.Expr("token_version + 1"),
			)

		if result.Error != nil {
			return result.Error
		}

		if result.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}

		// 4. 撤销所有尚未撤销的 Session
		result = tx.Model(&model.UserSession{}).
			Where(
				"user_id = ? AND revoked_at IS NULL",
				userID,
			).
			Update("revoked_at", revokedAt)

		if result.Error != nil {
			return result.Error
		}

		return nil
	})

	if err != nil {
		return nil, err
	}

	return sessions, nil
}

// 查询用户有效 Session
func (r *UserSessionRepository) FindActiveBySessionID(
	ctx context.Context,
	userID uint,
	sessionID string,
	now time.Time,
) (*model.UserSession, error) {
	var session model.UserSession

	err := r.db.WithContext(ctx).
		Where(
			"user_id = ? AND session_id = ? AND revoked_at IS NULL AND expires_at > ?",
			userID,
			sessionID,
			now,
		).
		First(&session).Error

	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	return &session, nil
}

// 更新 Session 活跃时间
func (r *UserSessionRepository) TouchLastActive(
	userID uint,
	sessionID string,
	now time.Time,
	interval time.Duration,
) (bool, error) {
	result := r.db.Model(&model.UserSession{}).
		Where(
			"user_id = ? AND session_id = ? AND revoked_at IS NULL AND expires_at > ? AND last_active_at <= ?",
			userID,
			sessionID,
			now,
			now.Add(-interval),
		).
		Update("last_active_at", now)

	if result.Error != nil {
		return false, result.Error
	}

	return result.RowsAffected > 0, nil
}
