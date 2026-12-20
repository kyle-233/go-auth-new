package repository

import (
	"errors"
	"time"

	"github.com/kyle-233/go-auth-new/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type PasswordResetRepository struct {
	db *gorm.DB
}

func NewPasswordResetRepository(db *gorm.DB) *PasswordResetRepository {
	return &PasswordResetRepository{
		db: db,
	}
}

func (r *PasswordResetRepository) Create(
	record *model.PasswordReset,
) error {
	return r.db.Create(record).Error
}

func (r *PasswordResetRepository) FindByTokenHash(
	tokenHash string,
) (*model.PasswordReset, error) {
	var record model.PasswordReset

	result := r.db.
		Where("token_hash = ?", tokenHash).
		First(&record)

	if errors.Is(result.Error, gorm.ErrRecordNotFound) {
		return nil, nil
	}

	if result.Error != nil {
		return nil, result.Error
	}

	return &record, nil
}

func (r *PasswordResetRepository) DeleteByUserID(
	userID uint,
) error {
	return r.db.
		Where("user_id = ?", userID).
		Delete(&model.PasswordReset{}).
		Error
}

func (r *PasswordResetRepository) Consume(
	id uint,
	now time.Time,
) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		result := tx.
			Model(&model.PasswordReset{}).
			Where(
				"id = ? AND used_at IS NULL AND expires_at > ?",
				id,
				now,
			).
			Update("used_at", now)

		if result.Error != nil {
			return result.Error
		}

		if result.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}

		return nil
	})
}

func (r *PasswordResetRepository) ConsumeAndUpdatePassword(
	id uint,
	userID uint,
	hashedPassword string,
	now time.Time,
) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		// 1. 原子消费 Token
		result := tx.
			Model(&model.PasswordReset{}).
			Where(
				"id = ? AND user_id = ? AND used_at IS NULL AND expires_at > ?",
				id,
				userID,
				now,
			).
			Update("used_at", now)

		if result.Error != nil {
			return result.Error
		}

		if result.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}

		// 2. 更新用户密码
		userResult := tx.Model(&model.User{}).
			Where("id = ?", userID).
			Updates(map[string]interface{}{
				"password":      hashedPassword,
				"token_version": gorm.Expr("token_version + 1"),
			})

		if userResult.Error != nil {
			return userResult.Error
		}

		if userResult.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}

		return nil
	})
}

// ReplaceByUserID 删除用户旧的密码重置记录，并创建新的记录
func (r *PasswordResetRepository) ReplaceByUserID(
	userID uint,
	record *model.PasswordReset,
) error {
	if userID == 0 {
		return errors.New("invalid user id")
	}

	if record == nil {
		return errors.New("password reset record is nil")
	}

	if record.UserID != userID {
		return errors.New("user id mismatch")
	}

	return r.db.Transaction(func(tx *gorm.DB) error {
		// 1. 锁定用户记录，避免同一用户并发替换
		var user model.User

		if err := tx.
			Clauses(clause.Locking{Strength: "UPDATE"}).
			First(&user, userID).Error; err != nil {
			return err
		}

		// 2. 删除用户旧的密码重置记录
		if err := tx.
			Where("user_id = ?", userID).
			Delete(&model.PasswordReset{}).Error; err != nil {
			return err
		}

		// 3. 创建新的密码重置记录
		if err := tx.Create(record).Error; err != nil {
			return err
		}

		return nil
	})
}
