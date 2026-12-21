package handler

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kyle-233/go-auth-new/config"
	"github.com/kyle-233/go-auth-new/internal/dto"
	"github.com/kyle-233/go-auth-new/internal/middleware"
	"github.com/kyle-233/go-auth-new/internal/service"
	"github.com/kyle-233/go-auth-new/pkg/response"
)

type AuthHandler struct {
	authService *service.AuthService
	cfg         *config.Config
}

func NewAuthHandler(
	authService *service.AuthService,
	cfg *config.Config,
) *AuthHandler {
	return &AuthHandler{
		authService: authService,
		cfg:         cfg,
	}
}

// POST /api/v1/auth/register
func (h *AuthHandler) Register(c *gin.Context) {
	var req dto.RegisterRequest

	// 1. 绑定并验证请求参数
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(
			c,
			http.StatusBadRequest,
			40001,
			"invalid request parameters",
		)
		return
	}

	// 2. 调用注册业务
	user, err := h.authService.Register(&req)

	if err != nil {
		switch {
		case errors.Is(err, service.ErrEmailExists):
			response.Fail(c, http.StatusConflict, 40902, "email already exists")

		case errors.Is(err, service.ErrPasswordTooLong):
			response.Fail(c, http.StatusBadRequest, 40002, "password exceeds 72 bytes")

		default:
			response.Fail(c, http.StatusInternalServerError, 50001, "registration failed")
		}
		return
	}

	// 3. 返回注册结果
	response.SuccessWithMessage(c, "registration successful", user)
}

func (h *AuthHandler) Login(c *gin.Context) {
	var req dto.LoginRequest

	// 1. 解析请求参数
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, http.StatusBadRequest, 40001, "invalid request")
		return
	}

	// 2. 获取设备信息
	deviceName := c.GetHeader("X-Device-Name")
	if deviceName == "" {
		deviceName = "Unknown Device"
	}

	clientIP := c.ClientIP()

	device := dto.CreateSessionRequest{
		DeviceName: deviceName,
		UserAgent:  c.Request.UserAgent(),
		IPAddress:  clientIP,
	}

	// 3. 调用 Service
	result, refreshToken, err := h.authService.Login(
		c.Request.Context(),
		req,
		device,
		clientIP,
	)

	if err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidCredentials):
			response.Fail(
				c,
				http.StatusUnauthorized,
				40101,
				"invalid email or password",
			)

		case errors.Is(err, service.ErrLoginAccountLocked):
			response.Fail(
				c,
				http.StatusTooManyRequests,
				42901,
				"too many failed login attempts, try again later",
			)

		case errors.Is(err, service.ErrLoginIPLimited):
			response.Fail(
				c,
				http.StatusTooManyRequests,
				42902,
				"too many login requests, try again later",
			)
		case errors.Is(err, service.ErrLoginRateLimitUnavailable):
			response.Fail(
				c,
				http.StatusServiceUnavailable,
				50301,
				"login service temporarily unavailable",
			)

		default:
			// Redis 限流存储故障时不能放行登录。
			// 这里暂时将非业务错误视为服务端错误。
			response.Fail(
				c,
				http.StatusInternalServerError,
				50001,
				"internal server error",
			)
		}
		return
	}

	// 4. 设置 Cookie
	c.SetSameSite(http.SameSiteLaxMode)

	c.SetCookie(
		"refresh_token",
		refreshToken,
		int(h.cfg.JWTRefreshExpire.Seconds()),
		"/api/v1/auth",
		"",
		h.cfg.CookieSecure,
		true,
	)

	// 5. 返回登录结果
	response.SuccessWithMessage(c, "login successful", result)
}

func (h *AuthHandler) Refresh(c *gin.Context) {
	// 1. 获取 Refresh Token Cookie
	oldRefreshToken, err := c.Cookie("refresh_token")
	if err != nil {
		response.Fail(c, http.StatusUnauthorized, 40101, "refresh token missing")
		return
	}

	// 2. 调用 Service 刷新
	result, err := h.authService.Refresh(
		c.Request.Context(),
		oldRefreshToken,
	)
	if err != nil {
		response.Fail(c, http.StatusUnauthorized, 40101, "invalid refresh token")
		return
	}

	c.SetSameSite(http.SameSiteLaxMode)

	// 3. 更新 Refresh Token Cookie
	c.SetCookie(
		"refresh_token",
		result.RefreshToken,
		int(h.cfg.JWTRefreshExpire.Seconds()),
		"/api/v1/auth",
		"",
		h.cfg.CookieSecure,
		true,
	)

	// 4. 返回新的 Access Token
	response.Success(c, gin.H{
		"access_token": result.AccessToken,
		"token_type":   "Bearer",
		"expires_in":   int(h.cfg.JWTAccessExpire.Seconds()),
	})
}

func (h *AuthHandler) Logout(c *gin.Context) {
	// 1. 获取 Refresh Token
	refreshToken, err := c.Cookie("refresh_token")
	if err != nil {
		response.Fail(
			c,
			http.StatusUnauthorized,
			40101,
			"refresh token missing",
		)
		return
	}

	// 2. 调用 Service
	err = h.authService.Logout(
		c.Request.Context(),
		refreshToken,
	)

	if err != nil {
		response.Fail(
			c,
			http.StatusUnauthorized,
			40101,
			"invalid refresh token",
		)
		return
	}

	// 3. 清除 Cookie
	c.SetCookie(
		"refresh_token",
		"",
		-1,
		"/api/v1/auth",
		"",
		h.cfg.CookieSecure,
		true,
	)

	// 4. 返回结果
	response.SuccessWithMessage(
		c,
		"logout successful",
		nil,
	)
}

// POST /api/v1/auth/logout-all
func (h *AuthHandler) LogoutAll(c *gin.Context) {
	// 1. 获取当前登录用户 ID
	value, exists := c.Get(middleware.ContextUserIDKey)
	if !exists {
		response.Fail(
			c,
			http.StatusUnauthorized,
			40101,
			"unauthorized",
		)
		return
	}

	userID, ok := value.(uint)
	if !ok || userID == 0 {
		response.Fail(
			c,
			http.StatusUnauthorized,
			40101,
			"invalid user identity",
		)
		return
	}

	// 2. 调用 Service
	if err := h.authService.LogoutAll(
		c.Request.Context(),
		userID,
	); err != nil {
		response.Fail(
			c,
			http.StatusInternalServerError,
			50001,
			"logout all failed",
		)
		return
	}

	// 3. 清除当前浏览器的 Refresh Token Cookie
	c.SetCookie(
		"refresh_token",
		"",
		-1,
		"/api/v1/auth",
		"",
		h.cfg.CookieSecure,
		true,
	)

	// 4. 返回结果
	response.SuccessWithMessage(
		c,
		"logged out from all devices",
		nil,
	)
}
