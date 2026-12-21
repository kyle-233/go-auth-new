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

// dummyPasswordHash 用于邮箱不存在时执行 bcrypt 比较，降低用户枚举风险。
// 该 Hash 不是任何真实用户的密码 Hash。
var dummyPasswordHash = func() []byte {
	hash, err := bcrypt.GenerateFromPassword(
		[]byte("dummy-password-not-used-for-authentication"),
		bcrypt.DefaultCost,
	)
	if err != nil {
		panic(err)
	}

	return hash
}()

type AuthService struct {
	userRepo                 *repository.UserRepository
	cfg                      *config.Config
	refreshTokenStore        *redis.RefreshTokenStore
	emailVerificationService *EmailVerificationService
	sessionService           *SessionService
	loginRateLimitService    *LoginRateLimitService
	loginAuditService        *LoginAuditService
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
	sessionService *SessionService,
	loginRateLimitService *LoginRateLimitService,
	loginAuditService *LoginAuditService,
) *AuthService {
	return &AuthService{
		userRepo:                 userRepo,
		cfg:                      cfg,
		refreshTokenStore:        refreshTokenStore,
		emailVerificationService: emailVerificationService,
		sessionService:           sessionService,
		loginRateLimitService:    loginRateLimitService,
		loginAuditService:        loginAuditService,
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
	device dto.CreateSessionRequest,
	ip string,
) (*dto.LoginResponse, string, error) {

	// 1. 规范化邮箱
	email := strings.ToLower(strings.TrimSpace(req.Email))

	// 2. 登录前检查 IP 限流和账号锁定
	if err := s.loginRateLimitService.CheckLogin(ctx, email, ip); err != nil {
		event := ""

		switch {
		case errors.Is(err, ErrLoginAccountLocked):
			event = model.LoginAuditAccountLocked

		case errors.Is(err, ErrLoginIPLimited):
			event = model.LoginAuditIPLimited

		case errors.Is(err, ErrLoginRateLimitUnavailable):
			event = model.LoginAuditRateLimitUnavailable
		}

		if event != "" {
			s.recordLoginAudit(ctx, LoginAuditInput{
				Email:      email,
				Event:      event,
				IPAddress:  ip,
				UserAgent:  device.UserAgent,
				DeviceName: device.DeviceName,
			})
		}

		return nil, "", err
	}

	// 统一处理登录失败：记录失败次数
	recordFailure := func() error {
		locked, err := s.loginRateLimitService.RecordFailure(ctx, email)
		if err != nil {
			return err
		}

		if locked {
			return ErrLoginAccountLocked
		}

		return nil
	}

	// 3. 查询用户
	user, err := s.userRepo.FindByEmail(email)
	if err != nil {
		return nil, "", err
	}

	// 4. 选择用于 bcrypt 比较的 Hash
	passwordHash := dummyPasswordHash

	if user != nil {
		passwordHash = []byte(user.Password)
	}

	// bcrypt 最多接受 72 字节密码。
	// 对超长密码使用固定替代值进行比较，避免提前返回造成时间差异。
	password := []byte(req.Password)
	invalidPasswordLength := len(password) > 72

	if invalidPasswordLength {
		password = []byte("dummy-invalid-password")
	}

	compareErr := bcrypt.CompareHashAndPassword(
		passwordHash,
		password,
	)

	if user == nil || invalidPasswordLength || compareErr != nil {
		var userID *uint
		if user != nil {
			userID = &user.ID
		}

		// 先记录密码验证失败
		s.recordLoginAudit(ctx, LoginAuditInput{
			UserID:     userID,
			Email:      email,
			Event:      model.LoginAuditFailed,
			IPAddress:  ip,
			UserAgent:  device.UserAgent,
			DeviceName: device.DeviceName,
		})

		// 更新登录失败次数
		if err := recordFailure(); err != nil {
			if errors.Is(err, ErrLoginAccountLocked) {
				s.recordLoginAudit(ctx, LoginAuditInput{
					UserID:     userID,
					Email:      email,
					Event:      model.LoginAuditAccountLocked,
					IPAddress:  ip,
					UserAgent:  device.UserAgent,
					DeviceName: device.DeviceName,
				})
			}

			return nil, "", err
		}

		return nil, "", ErrInvalidCredentials
	}

	// 5. 创建登录 Session
	device.UserID = user.ID

	session, err := s.sessionService.CreateSession(device)
	if err != nil {
		return nil, "", err
	}

	sessionID := session.SessionID

	// 如果后续步骤失败，撤销刚创建的 Session
	rollbackSession := func() {
		if err := s.sessionService.RevokeSession(ctx, user.ID, sessionID); err != nil {
			log.Printf(
				"rollback session failed, userID=%d, sessionID=%s, error=%v",
				user.ID,
				sessionID,
				err,
			)
		}
	}

	// 6. 生成 Access Token
	accessToken, _, err := jwtUtil.GenerateTokenWithVersion(
		s.cfg.JWTAccessSecret,
		user.ID,
		jwtUtil.TokenTypeAccess,
		user.TokenVersion,
		sessionID,
		s.cfg.JWTAccessExpire,
	)
	if err != nil {
		rollbackSession()
		return nil, "", err
	}

	// 7. 生成 Refresh Token
	refreshToken, refreshJTI, err := jwtUtil.GenerateTokenWithVersion(
		s.cfg.JWTRefreshSecret,
		user.ID,
		jwtUtil.TokenTypeRefresh,
		user.TokenVersion,
		sessionID,
		s.cfg.JWTRefreshExpire,
	)
	if err != nil {
		rollbackSession()
		return nil, "", err
	}

	// 8. 保存 Refresh Token 到 Redis
	err = s.refreshTokenStore.Save(
		ctx,
		refreshJTI,
		user.ID,
		sessionID,
		s.cfg.JWTRefreshExpire,
	)
	if err != nil {
		rollbackSession()
		return nil, "", err
	}

	// 9. 登录成功，重置账号失败次数
	if err := s.loginRateLimitService.ResetFailures(ctx, email); err != nil {
		// 限流状态清理失败不应忽略，应记录日志供排查。
		// 登录凭据和 Session 已经创建，当前仍返回登录成功。
		log.Printf(
			"reset login failures failed, userID=%d, error=%v",
			user.ID,
			err,
		)
	}

	s.recordLoginAudit(ctx, LoginAuditInput{
		UserID:     &user.ID,
		Email:      email,
		Event:      model.LoginAuditSuccess,
		IPAddress:  ip,
		UserAgent:  device.UserAgent,
		DeviceName: device.DeviceName,
	})

	// 10. 返回登录结果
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

	sessionID := claims.SessionID

	// 验证 Session
	_, err = s.sessionService.ValidateSession(
		sessionID,
		userID,
	)
	if err != nil {
		return nil, ErrInvalidRefreshToken
	}

	// 3. 生成新的 Access Token
	newAccessToken, _, err := jwtUtil.GenerateTokenWithVersion(
		s.cfg.JWTAccessSecret,
		user.ID,
		jwtUtil.TokenTypeAccess,
		user.TokenVersion,
		sessionID,
		s.cfg.JWTAccessExpire,
	)
	if err != nil {
		return nil, err
	}

	// 4. 生成新的 Refresh Token
	newRefreshToken, newJTI, err := jwtUtil.GenerateTokenWithVersion(
		s.cfg.JWTRefreshSecret,
		user.ID,
		jwtUtil.TokenTypeRefresh,
		user.TokenVersion,
		sessionID,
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
		claims.SessionID,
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

	// 3. 验证 Session
	_, err = s.sessionService.ValidateSession(
		claims.SessionID,
		userID,
	)
	if err != nil {
		return ErrInvalidRefreshToken
	}

	// 4. 撤销整个 Session
	return s.sessionService.RevokeSession(
		ctx,
		userID,
		claims.SessionID,
	)
}

// LogoutAll 退出当前用户的所有设备
func (s *AuthService) LogoutAll(
	ctx context.Context,
	userID uint,
) error {
	if userID == 0 {
		return ErrInvalidSession
	}

	return s.sessionService.RevokeAllSessions(ctx, userID)
}

func (s *AuthService) recordLoginAudit(
	ctx context.Context,
	input LoginAuditInput,
) {
	if s.loginAuditService == nil {
		return
	}

	if err := s.loginAuditService.Record(ctx, input); err != nil {
		log.Printf("failed to record login audit: %v", err)
	}
}
