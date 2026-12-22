package repository

import (
	"time"

	"github.com/kyle-233/go-auth-new/internal/model"
	"gorm.io/gorm"
)

type EmailVerificationRepository struct {
	db *gorm.DB
}

func NewEmailVerificationRepository(db *gorm.DB) *EmailVerificationRepository {
	return &EmailVerificationRepository{
		db: db,
	}
}

func (r *EmailVerificationRepository) Create(
	record *model.EmailVerification,
) error {
	return r.db.Create(record).Error
}

func (r *EmailVerificationRepository) FindByTokenHash(
	tokenHash string,
) (*model.EmailVerification, error) {
	var record model.EmailVerification

	result := r.db.
		Where("token_hash = ?", tokenHash).
		First(&record)

	if result.Error != nil {
		if result.Error == gorm.ErrRecordNotFound {
			return nil, nil
		}

		return nil, result.Error
	}

	return &record, nil
}

// DeleteByUserIDAndPurpose 根据用户和验证用途删除记录
func (r *EmailVerificationRepository) DeleteByUserIDAndPurpose(
	userID uint,
	purpose string,
) error {
	return r.db.
		Where("user_id = ? AND purpose = ?", userID, purpose).
		Delete(&model.EmailVerification{}).
		Error
}

func (r *EmailVerificationRepository) MarkAsUsed(
	id uint,
) error {
	now := time.Now()

	result := r.db.
		Model(&model.EmailVerification{}).
		Where("id = ? AND used_at IS NULL", id).
		Update("used_at", now)

	if result.Error != nil {
		return result.Error
	}

	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}

	return nil
}

func (r *EmailVerificationRepository) DeleteExpired(
	now time.Time,
) error {
	return r.db.
		Where("expires_at <= ?", now).
		Delete(&model.EmailVerification{}).
		Error
}

// ConsumeAndVerify 消费 Token 并更新用户邮箱验证状态
func (r *EmailVerificationRepository) ConsumeAndVerify(
	recordID uint,
	userID uint,
	now time.Time,
) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		result := tx.
			Model(&model.EmailVerification{}).
			Where(
				"id = ? AND user_id = ? AND used_at IS NULL AND expires_at > ?",
				recordID,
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

		result = tx.
			Model(&model.User{}).
			Where("id = ?", userID).
			Updates(map[string]any{
				"email_verified":    true,
				"email_verified_at": now,
			})

		if result.Error != nil {
			return result.Error
		}

		if result.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}

		return nil
	})
}

// ConsumeAndChangeEmail 消费验证 Token 并更新用户邮箱
func (r *EmailVerificationRepository) ConsumeAndChangeEmail(
	recordID uint,
	userID uint,
	newEmail string,
	now time.Time,
) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		// 1. 原子消费 Token
		result := tx.
			Model(&model.EmailVerification{}).
			Where(
				"id = ? AND user_id = ? AND email = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?",
				recordID,
				userID,
				newEmail,
				model.EmailVerificationPurposeChange,
				now,
			).
			Update("used_at", now)

		if result.Error != nil {
			return result.Error
		}

		if result.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}

		// 2. 更新用户邮箱，并重置邮箱验证时间
		result = tx.
			Model(&model.User{}).
			Where("id = ?", userID).
			Updates(map[string]any{
				"email":             newEmail,
				"email_verified":    true,
				"email_verified_at": now,
			})

		if result.Error != nil {
			return result.Error
		}

		if result.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}

		return nil
	})
}
