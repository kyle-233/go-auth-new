package repository

import (
	"errors"
	"time"

	"github.com/kyle-233/go-auth-new/internal/model"
	"gorm.io/gorm"
)

type UserRepository struct {
	db *gorm.DB
}

func NewUserRepository(db *gorm.DB) *UserRepository {
	return &UserRepository{
		db: db,
	}
}

// 根据邮箱查询用户
func (r *UserRepository) FindByEmail(email string) (*model.User, error) {
	var user model.User

	result := r.db.Where("email = ?", email).Limit(1).Find(&user)

	if result.Error != nil {
		return nil, result.Error
	}

	if result.RowsAffected == 0 {
		return nil, nil
	}

	return &user, nil
}

// 根据用户名查询用户
func (r *UserRepository) FindByNickname(nickname string) (*model.User, error) {
	var user model.User

	result := r.db.Where("nickname = ?", nickname).Limit(1).Find(&user)
	if result.Error != nil {
		return nil, result.Error
	}

	if result.RowsAffected == 0 {
		return nil, nil
	}

	return &user, nil
}

// 获取用户列表
func (r *UserRepository) FindAll(page, pageSize int) ([]model.User, int64, error) {
	var users []model.User
	var total int64

	if err := r.db.Model(&model.User{}).Count(&total).Error; err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize

	err := r.db.
		Select("id", "username", "email", "nickname", "avatar", "email_verified", "created_at", "updated_at").
		Order("id DESC").
		Limit(pageSize).
		Offset(offset).
		Find(&users).Error

	if err != nil {
		return nil, 0, err
	}

	return users, total, nil
}

// 创建用户
func (r *UserRepository) Create(user *model.User) error {
	return r.db.Create(user).Error
}

// 根据用户名或邮箱查询用户
func (r *UserRepository) FindByNicknameOrEmail(
	nickname, email string,
) (*model.User, error) {
	var user model.User

	result := r.db.
		Where("nickname = ? OR email = ?", nickname, email).
		First(&user)

	if result.Error != nil {
		if errors.Is(result.Error, gorm.ErrRecordNotFound) {
			return nil, nil
		}

		return nil, result.Error
	}

	return &user, nil
}

func (r *UserRepository) FindByID(id uint) (*model.User, error) {
	var user model.User

	result := r.db.First(&user, id)

	if result.Error != nil {
		if errors.Is(result.Error, gorm.ErrRecordNotFound) {
			return nil, nil
		}

		return nil, result.Error
	}

	return &user, nil
}

// UpdateFields 更新用户指定字段
func (r *UserRepository) UpdateFields(
	id uint,
	updates map[string]interface{},
) error {
	allowedFields := map[string]bool{
		"nickname": true,
		"avatar":   true,
		"email":    true,
	}

	for field := range updates {
		if !allowedFields[field] {
			return errors.New("field is not allowed to update: " + field)
		}
	}

	result := r.db.
		Model(&model.User{}).
		Where("id = ?", id).
		Updates(updates)

	if result.Error != nil {
		return result.Error
	}

	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}

	return nil
}

func (r *UserRepository) UpdatePassword(
	userID uint,
	hashedPassword string,
) error {
	result := r.db.Model(&model.User{}).
		Where("id = ?", userID).
		Updates(map[string]interface{}{
			"password":      hashedPassword,
			"token_version": gorm.Expr("token_version + 1"),
		})

	if result.Error != nil {
		return result.Error
	}

	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}

	return nil
}

// MarkEmailAsVerified 标记邮箱已验证
func (r *UserRepository) MarkEmailAsVerified(
	userID uint,
	verifiedAt time.Time,
) error {
	result := r.db.
		Model(&model.User{}).
		Where("id = ?", userID).
		Updates(map[string]any{
			"email_verified":    true,
			"email_verified_at": verifiedAt,
		})

	if result.Error != nil {
		return result.Error
	}

	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}

	return nil
}

// UpdatePasswordIfUnchanged 仅当当前密码 Hash 未发生变化时更新密码
func (r *UserRepository) UpdatePasswordIfUnchanged(
	userID uint,
	oldHashedPassword string,
	newHashedPassword string,
) error {
	result := r.db.
		Model(&model.User{}).
		Where(
			"id = ? AND password = ?",
			userID,
			oldHashedPassword,
		).
		Updates(map[string]interface{}{
			"password":      newHashedPassword,
			"token_version": gorm.Expr("token_version + 1"),
		})

	if result.Error != nil {
		return result.Error
	}

	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}

	return nil
}

// IncrementTokenVersion 递增用户 TokenVersion，使所有旧 Token 失效
func (r *UserRepository) IncrementTokenVersion(userID uint) error {
	if userID == 0 {
		return errors.New("invalid user id")
	}

	result := r.db.
		Model(&model.User{}).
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

	return nil
}
