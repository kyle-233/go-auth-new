package service

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kyle-233/go-auth-new/internal/dto"
	"github.com/kyle-233/go-auth-new/internal/model"
	"github.com/kyle-233/go-auth-new/internal/repository"
	"github.com/kyle-233/go-auth-new/pkg/redis"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

var (
	ErrUserNotFound       = errors.New("user not found")
	ErrNicknameExists     = errors.New("nickname already exists")
	ErrInvalidUserUpdate  = errors.New("invalid user update")
	ErrInvalidOldPassword = errors.New("invalid old password")
	ErrPasswordSameAsOld  = errors.New("new password is same as old password")
	ErrPasswordMismatch   = errors.New("password confirmation does not match")
)

var (
	ErrLastAdmin   = repository.ErrLastAdmin
	ErrInvalidRole = repository.ErrInvalidRole
)

type UserService struct {
	userRepo          *repository.UserRepository
	refreshTokenStore *redis.RefreshTokenStore
}

func NewUserService(
	userRepo *repository.UserRepository,
	refreshTokenStore *redis.RefreshTokenStore,
) *UserService {
	return &UserService{
		userRepo:          userRepo,
		refreshTokenStore: refreshTokenStore,
	}
}

// 根据 ID 获取用户
func (s *UserService) GetUserByID(id uint) (*model.User, error) {
	user, err := s.userRepo.FindByID(id)

	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrUserNotFound
	}

	if err != nil {
		return nil, err
	}

	return user, nil
}

// 获取用户列表
func (s *UserService) GetUserList(page, pageSize int) ([]model.User, int64, error) {
	if page < 1 {
		page = 1
	}

	if pageSize < 1 {
		pageSize = 10
	}

	if pageSize > 100 {
		pageSize = 100
	}

	return s.userRepo.FindAll(page, pageSize)
}

// GetCurrentUser 获取当前登录用户信息
func (s *UserService) GetCurrentUser(userID uint) (*dto.UserResponse, error) {
	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return nil, err
	}

	if user == nil {
		return nil, ErrUserNotFound
	}

	return &dto.UserResponse{
		ID:            user.ID,
		Nickname:      user.Nickname,
		Email:         user.Email,
		Avatar:        user.Avatar,
		EmailVerified: user.EmailVerified,
	}, nil
}

// UpdateUser 更新当前用户资料
func (s *UserService) UpdateUser(
	userID uint,
	req dto.UpdateUserRequest,
) (*dto.UserResponse, error) {
	updates := make(map[string]interface{})

	// 1. 检查昵称
	if req.Nickname != nil {
		nickname := strings.TrimSpace(*req.Nickname)

		if nickname == "" {
			return nil, ErrInvalidUserUpdate
		}

		if len([]rune(nickname)) > 64 {
			return nil, ErrInvalidUserUpdate
		}

		// 2. 检查昵称是否已经被其他用户使用
		existingUser, err := s.userRepo.FindByNickname(nickname)
		if err != nil {
			return nil, err
		}

		if existingUser != nil && existingUser.ID != userID {
			return nil, ErrNicknameExists
		}

		updates["nickname"] = nickname
	}

	// 3. 检查头像
	if req.Avatar != nil {
		avatar := strings.TrimSpace(*req.Avatar)

		if len([]rune(avatar)) > 500 {
			return nil, ErrInvalidUserUpdate
		}

		updates["avatar"] = avatar
	}

	// 4. 检查是否至少提交一个字段
	if len(updates) == 0 {
		return nil, ErrInvalidUserUpdate
	}

	// 5. 更新数据库
	if err := s.userRepo.UpdateFields(userID, updates); err != nil {
		if errors.Is(err, gorm.ErrDuplicatedKey) {
			return nil, ErrNicknameExists
		}

		return nil, err
	}

	// 6. 查询最新用户信息
	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return nil, err
	}

	if user == nil {
		return nil, ErrUserNotFound
	}

	// 7. 返回 DTO
	return &dto.UserResponse{
		ID:            user.ID,
		Nickname:      user.Nickname,
		Email:         user.Email,
		Avatar:        user.Avatar,
		EmailVerified: user.EmailVerified,
	}, nil
}

// ChangePassword 修改用户密码
// ChangePassword 修改用户密码
func (s *UserService) ChangePassword(
	ctx context.Context,
	userID uint,
	req dto.ChangePasswordRequest,
) error {
	// 1. 检查新密码长度
	if utf8.RuneCountInString(req.NewPassword) < 8 {
		return ErrPasswordTooShort
	}

	// 2. bcrypt 最多支持 72 字节
	if len([]byte(req.NewPassword)) > 72 {
		return ErrPasswordTooLong
	}

	// 3. 检查两次新密码是否一致
	if req.NewPassword != req.ConfirmPassword {
		return ErrPasswordMismatch
	}

	// 4. 查询用户
	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return err
	}

	if user == nil {
		return ErrUserNotFound
	}

	// 5. 验证当前密码
	err = bcrypt.CompareHashAndPassword(
		[]byte(user.Password),
		[]byte(req.OldPassword),
	)
	if err != nil {
		return ErrInvalidOldPassword
	}

	// 6. 检查新密码是否与旧密码相同
	err = bcrypt.CompareHashAndPassword(
		[]byte(user.Password),
		[]byte(req.NewPassword),
	)

	if err == nil {
		return ErrPasswordSameAsOld
	}

	if !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return err
	}

	// 7. 加密新密码
	hashedPassword, err := bcrypt.GenerateFromPassword(
		[]byte(req.NewPassword),
		bcrypt.DefaultCost,
	)
	if err != nil {
		return err
	}

	// 8. 更新密码、递增 TokenVersion、撤销 Session
	sessions, err := s.userRepo.UpdatePasswordIfUnchanged(
		userID,
		user.Password,
		string(hashedPassword),
	)

	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrInvalidOldPassword
	}

	if err != nil {
		return err
	}

	// 9. 清理 Redis 中所有 Session 的 Refresh Token
	sessionTTLs := buildSessionTTLs(sessions, time.Now())

	if err := s.refreshTokenStore.RevokeAll(
		ctx,
		userID,
		sessionTTLs,
	); err != nil {
		log.Printf(
			"failed to revoke refresh tokens after password change, userID=%d, error=%v",
			userID,
			err,
		)
	}

	return nil
}

// UpdateUserRole 管理员修改用户角色
func (s *UserService) UpdateUserRole(
	userID uint,
	role string,
) error {
	if userID == 0 {
		return ErrInvalidUserUpdate
	}

	if role != model.UserRoleUser && role != model.UserRoleAdmin {
		return ErrInvalidUserUpdate
	}

	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return err
	}

	if user == nil {
		return ErrUserNotFound
	}

	return s.userRepo.UpdateRole(userID, role)
}
