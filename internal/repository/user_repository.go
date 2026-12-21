package repository

import (
	"errors"
	"time"

	"github.com/kyle-233/go-auth-new/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrLastAdmin   = errors.New("cannot demote the last administrator")
	ErrInvalidRole = errors.New("invalid user role")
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
// FindAll 获取用户列表
func (r *UserRepository) FindAll(
	page, pageSize int,
) ([]model.User, int64, error) {
	var users []model.User
	var total int64

	query := r.db.Model(&model.User{})

	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize

	err := query.
		Select(
			"id",
			"nickname",
			"email",
			"avatar",
			"role",
			"email_verified",
			"created_at",
			"updated_at",
		).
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
// UpdateFields 更新用户允许修改的资料字段
func (r *UserRepository) UpdateFields(
	id uint,
	updates map[string]interface{},
) error {
	if id == 0 || len(updates) == 0 {
		return errors.New("invalid user update")
	}

	// 只允许修改普通资料
	allowedFields := map[string]bool{
		"nickname": true,
		"avatar":   true,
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
) ([]model.UserSession, error) {
	if userID == 0 {
		return nil, errors.New("invalid user id")
	}

	var sessions []model.UserSession

	err := r.db.Transaction(func(tx *gorm.DB) error {
		// 1. 锁定用户记录，串行化同一用户的认证状态变更
		var user model.User

		if err := tx.
			Clauses(clause.Locking{Strength: "UPDATE"}).
			First(&user, userID).Error; err != nil {
			return err
		}

		// 2. 检查密码 Hash 是否仍然是读取时的旧值
		if user.Password != oldHashedPassword {
			return gorm.ErrRecordNotFound
		}

		// 3. 查询该用户尚未撤销的 Session
		if err := tx.
			Where("user_id = ? AND revoked_at IS NULL", userID).
			Find(&sessions).Error; err != nil {
			return err
		}

		// 4. 更新密码并递增 TokenVersion
		result := tx.Model(&model.User{}).
			Where("id = ?", userID).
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

		// 5. 撤销该用户所有未撤销 Session
		return tx.Model(&model.UserSession{}).
			Where("user_id = ? AND revoked_at IS NULL", userID).
			Update("revoked_at", time.Now()).Error
	})

	if err != nil {
		return nil, err
	}

	return sessions, nil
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

// UpdateRole 修改用户角色
func (r *UserRepository) UpdateRole(
	userID uint,
	role string,
) error {
	if userID == 0 {
		return errors.New("invalid user id")
	}

	if role != model.UserRoleUser && role != model.UserRoleAdmin {
		return ErrInvalidRole
	}

	return r.db.Transaction(func(tx *gorm.DB) error {
		// 1. 锁定当前所有管理员记录。
		// 角色变更操作通过这些行锁串行化。
		var admins []model.User

		if err := tx.
			Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("role = ?", model.UserRoleAdmin).
			Order("id ASC").
			Find(&admins).Error; err != nil {
			return err
		}

		// 2. 锁定目标用户
		var user model.User

		if err := tx.
			Clauses(clause.Locking{Strength: "UPDATE"}).
			First(&user, userID).Error; err != nil {
			return err
		}

		// 3. 角色没有变化，无需更新
		if user.Role == role {
			return nil
		}

		// 4. 防止降级最后一个管理员
		if user.Role == model.UserRoleAdmin &&
			role == model.UserRoleUser &&
			len(admins) <= 1 {
			return ErrLastAdmin
		}

		// 5. 更新角色
		return tx.Model(&user).
			Update("role", role).Error
	})
}
