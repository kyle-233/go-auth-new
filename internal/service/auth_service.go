package service

import (
	"context"
	"errors"
	"log"
	"strconv"
	"strings"

	"github.com/kyle-233/go-auth-new/config"
	"github.com/kyle-233/go-auth-new/internal/dto"
	"github.com/kyle-233/go-auth-new/internal/model"
	"github.com/kyle-233/go-auth-new/internal/repository"

	jwtUtil "github.com/kyle-233/go-auth-new/pkg/jwt"
	"github.com/kyle-233/go-auth-new/pkg/redis"
	"github.com/kyle-233/go-auth-new/pkg/utils"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrEmailExists         = errors.New("email already exists")
	ErrPasswordTooLong     = errors.New("password exceeds 72 bytes")
	ErrInvalidCredentials  = errors.New("invalid email or password")
	ErrInvalidRefreshToken = errors.New("invalid refresh token")
)

type AuthService struct {
	userRepo                 *repository.UserRepository
	cfg                      *config.Config
	refreshTokenStore        *redis.RefreshTokenStore
	emailVerificationService *EmailVerificationService
}

type RefreshResult struct {
	AccessToken  string
	RefreshToken string
}

func NewAuthService(
	userRepo *repository.UserRepository,
	cfg *config.Config,
	refreshTokenStore *redis.RefreshTokenStore,
	emailVerificationService *EmailVerificationService,
) *AuthService {
	return &AuthService{
		userRepo:                 userRepo,
		cfg:                      cfg,
		refreshTokenStore:        refreshTokenStore,
		emailVerificationService: emailVerificationService,
	}
}

func (s *AuthService) Register(req *dto.RegisterRequest) (*dto.UserResponse, error) {
	email := strings.ToLower(strings.TrimSpace(req.Email))

	// 1. 检查密码字节长度
	if len([]byte(req.Password)) > 72 {
		return nil, ErrPasswordTooLong
	}

	// 2. 检查邮箱是否已注册
	existingUser, err := s.userRepo.FindByEmail(email)
	if err != nil {
		return nil, err
	}

	if existingUser != nil {
		return nil, ErrEmailExists
	}

	// 3. 生成唯一用户名
	var nickname string

	for i := 0; i < 5; i++ {
		candidate, err := utils.GenerateNickname()
		if err != nil {
			return nil, err
		}

		existingUser, err := s.userRepo.FindByNickname(candidate)
		if err != nil {
			return nil, err
		}

		// 没有查到用户，说明 nickname 可用
		if existingUser == nil {
			nickname = candidate
			break
		}
	}

	if nickname == "" {
		return nil, errors.New("failed to generate unique nickname")
	}

	// 4. bcrypt 加密密码
	hashedPassword, err := bcrypt.GenerateFromPassword(
		[]byte(req.Password),
		bcrypt.DefaultCost,
	)
	if err != nil {
		return nil, err
	}

	// 5. 创建用户
	user := &model.User{
		Nickname: nickname,
		Email:    email,
		Password: string(hashedPassword),
	}

	if err := s.userRepo.Create(user); err != nil {
		return nil, err
	}

	// 发送邮箱验证邮件
	if err := s.emailVerificationService.SendVerificationEmail(user.ID); err != nil {
		log.Printf(
			"send email verification failed, userID=%d, error=%v",
			user.ID,
			err,
		)
	}

	// 6. 返回用户信息
	return &dto.UserResponse{
		ID:            user.ID,
		Nickname:      user.Nickname,
		Email:         user.Email,
		Avatar:        user.Avatar,
		EmailVerified: user.EmailVerified,
	}, nil
}

func (s *AuthService) Login(
	ctx context.Context,
	req dto.LoginRequest,
) (*dto.LoginResponse, string, error) {

	// 1. 规范化邮箱
	email := strings.ToLower(strings.TrimSpace(req.Email))

	// 2. 查询用户
	user, err := s.userRepo.FindByEmail(email)
	if err != nil {
		return nil, "", err
	}

	if user == nil {
		return nil, "", ErrInvalidCredentials
	}

	// 3. 验证密码
	err = bcrypt.CompareHashAndPassword(
		[]byte(user.Password),
		[]byte(req.Password),
	)

	if err != nil {
		return nil, "", ErrInvalidCredentials
	}

	// 4. 生成 Access Token
	accessToken, _, err := jwtUtil.GenerateTokenWithVersion(
		s.cfg.JWTAccessSecret,
		user.ID,
		jwtUtil.TokenTypeAccess,
		user.TokenVersion,
		s.cfg.JWTAccessExpire,
	)
	if err != nil {
		return nil, "", err
	}

	// 5. 生成 Refresh Token
	refreshToken, refreshJTI, err := jwtUtil.GenerateTokenWithVersion(
		s.cfg.JWTRefreshSecret,
		user.ID,
		jwtUtil.TokenTypeRefresh,
		user.TokenVersion,
		s.cfg.JWTRefreshExpire,
	)
	if err != nil {
		return nil, "", err
	}

	// 5. 保存 Refresh Token 到 Redis
	err = s.refreshTokenStore.Save(
		ctx,
		refreshJTI,
		user.ID,
		s.cfg.JWTRefreshExpire,
	)
	if err != nil {
		return nil, "", err
	}

	// 6. 返回登录结果
	return &dto.LoginResponse{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int64(s.cfg.JWTAccessExpire.Seconds()),
		User: dto.UserResponse{
			ID:            user.ID,
			Nickname:      user.Nickname,
			Email:         user.Email,
			Avatar:        user.Avatar,
			EmailVerified: user.EmailVerified,
		},
	}, refreshToken, nil
}

func (s *AuthService) Refresh(
	ctx context.Context,
	oldRefreshToken string,
) (*RefreshResult, error) {

	// 1. 验证旧 Refresh Token
	claims, err := jwtUtil.ParseToken(
		s.cfg.JWTRefreshSecret,
		oldRefreshToken,
		"refresh",
	)
	if err != nil {
		return nil, ErrInvalidRefreshToken
	}

	// 2. 获取用户 ID
	userID64, err := strconv.ParseUint(claims.Subject, 10, 64)
	if err != nil {
		return nil, ErrInvalidRefreshToken
	}

	userID := uint(userID64)

	if uint64(userID) != userID64 {
		return nil, ErrInvalidRefreshToken
	}

	// 用户 ID 查询用户
	user, err := s.userRepo.FindByID(userID)
	if err != nil {
		return nil, err
	}

	if user == nil {
		return nil, ErrInvalidRefreshToken
	}

	// 检查 TokenVersion
	if claims.TokenVersion != user.TokenVersion {
		return nil, ErrInvalidRefreshToken
	}

	// 3. 生成新的 Access Token
	newAccessToken, _, err := jwtUtil.GenerateTokenWithVersion(
		s.cfg.JWTAccessSecret,
		user.ID,
		jwtUtil.TokenTypeAccess,
		user.TokenVersion,
		s.cfg.JWTAccessExpire,
	)
	if err != nil {
		return nil, err
	}

	// 4. 生成新的 Refresh Token
	newRefreshToken, newJTI, err := jwtUtil.GenerateTokenWithVersion(
		s.cfg.JWTRefreshSecret,
		userID,
		jwtUtil.TokenTypeRefresh,
		user.TokenVersion,
		s.cfg.JWTRefreshExpire,
	)
	if err != nil {
		return nil, err
	}

	// 5. 原子轮换 Redis 中的 Refresh Token
	err = s.refreshTokenStore.Rotate(
		ctx,
		claims.ID,
		newJTI,
		userID,
		s.cfg.JWTRefreshExpire,
	)
	if err != nil {
		return nil, ErrInvalidRefreshToken
	}

	return &RefreshResult{
		AccessToken:  newAccessToken,
		RefreshToken: newRefreshToken,
	}, nil
}

func (s *AuthService) Logout(
	ctx context.Context,
	refreshToken string,
) error {
	// 1. 验证 Refresh Token
	claims, err := jwtUtil.ParseToken(
		s.cfg.JWTRefreshSecret,
		refreshToken,
		jwtUtil.TokenTypeRefresh,
	)
	if err != nil {
		return ErrInvalidRefreshToken
	}

	// 2. 解析用户 ID
	userID64, err := strconv.ParseUint(claims.Subject, 10, 64)
	if err != nil || userID64 == 0 ||
		uint64(uint(userID64)) != userID64 {
		return ErrInvalidRefreshToken
	}

	userID := uint(userID64)

	// 3. 删除 Redis 中对应用户的 Refresh Token
	if err := s.refreshTokenStore.Delete(
		ctx,
		claims.ID,
		userID,
	); err != nil {
		return err
	}

	return nil
}

// LogoutAll 退出当前用户的所有设备
func (s *AuthService) LogoutAll(
	ctx context.Context,
	userID uint,
) error {
	if userID == 0 {
		return errors.New("invalid user id")
	}

	// 1. 递增 TokenVersion，使所有旧 Token 失效
	if err := s.userRepo.IncrementTokenVersion(userID); err != nil {
		return err
	}

	// 2. 删除 Redis 中该用户的所有 Refresh Token
	if err := s.refreshTokenStore.RevokeAll(ctx, userID); err != nil {
		// 数据库已经使旧 Token 失效，因此 Redis 清理失败不应
		// 导致接口返回失败，避免用户误以为退出操作未成功。
		log.Printf(
			"revoke all refresh tokens failed, userID=%d, error=%v",
			userID,
			err,
		)
	}

	return nil
}
