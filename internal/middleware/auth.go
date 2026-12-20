package middleware

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/kyle-233/go-auth-new/config"
	"github.com/kyle-233/go-auth-new/internal/repository"
	jwtUtil "github.com/kyle-233/go-auth-new/pkg/jwt"
	"github.com/kyle-233/go-auth-new/pkg/response"
)

const ContextUserIDKey = "userID"

// AuthMiddleware JWT 身份认证中间件
func AuthMiddleware(cfg *config.Config, userRepo *repository.UserRepository) gin.HandlerFunc {
	if cfg == nil {
		panic("auth middleware: config is nil")
	}

	if userRepo == nil {
		panic("auth middleware: user repository is nil")
	}
	return func(c *gin.Context) {
		// 1. 获取 Authorization 请求头
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			response.Fail(
				c,
				http.StatusUnauthorized,
				40101,
				"missing authorization header",
			)
			c.Abort()
			return
		}

		// 2. 解析 Bearer Token
		parts := strings.Fields(authHeader)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			response.Fail(
				c,
				http.StatusUnauthorized,
				40101,
				"invalid authorization header",
			)
			c.Abort()
			return
		}

		tokenString := parts[1]

		// 3. 验证 Access Token
		claims, err := jwtUtil.ParseToken(
			cfg.JWTAccessSecret,
			tokenString,
			jwtUtil.TokenTypeAccess,
		)
		if err != nil {
			response.Fail(
				c,
				http.StatusUnauthorized,
				40101,
				"invalid or expired access token",
			)
			c.Abort()
			return
		}

		// 4. 从 JWT Subject 中解析用户 ID
		userID64, err := strconv.ParseUint(
			claims.Subject,
			10,
			64,
		)
		if err != nil || userID64 == 0 ||
			uint64(uint(userID64)) != userID64 {
			response.Fail(
				c,
				http.StatusUnauthorized,
				40101,
				"invalid token subject",
			)
			c.Abort()
			return
		}
		userID := uint(userID64)
		user, err := userRepo.FindByID(userID)
		if err != nil {
			response.Fail(
				c,
				http.StatusInternalServerError,
				50001,
				"身份认证失败",
			)
			c.Abort()
			return
		}

		if user == nil {
			response.Fail(
				c,
				http.StatusUnauthorized,
				40101,
				"用户不存在",
			)
			c.Abort()
			return
		}

		if claims.TokenVersion != user.TokenVersion {
			response.Fail(
				c,
				http.StatusUnauthorized,
				40101,
				"登录状态已失效，请重新登录",
			)
			c.Abort()
			return
		}

		// 5. 将用户 ID 保存到 Gin Context
		c.Set(ContextUserIDKey, userID)

		// 6. 继续执行后续 Handler
		c.Next()
	}
}
