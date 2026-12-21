package middleware

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kyle-233/go-auth-new/config"
	"github.com/kyle-233/go-auth-new/internal/repository"
	jwtUtil "github.com/kyle-233/go-auth-new/pkg/jwt"
	"github.com/kyle-233/go-auth-new/pkg/response"
)

const (
	ContextUserIDKey    = "userID"
	ContextSessionIDKey = "sessionID"
	ContextUserRoleKey  = "userRole"
)

// AuthMiddleware JWT 身份认证中间件
func AuthMiddleware(
	cfg *config.Config,
	userRepo *repository.UserRepository,
	sessionRepo *repository.UserSessionRepository,
) gin.HandlerFunc {
	if cfg == nil {
		panic("auth middleware: config is nil")
	}

	if userRepo == nil {
		panic("auth middleware: user repository is nil")
	}

	if sessionRepo == nil {
		panic("auth middleware: session repository is nil")
	}

	return func(c *gin.Context) {
		// 1. 获取 Authorization 请求头
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			response.Fail(c, http.StatusUnauthorized, 40101, "missing authorization header")
			c.Abort()
			return
		}

		// 2. 解析 Bearer Token
		parts := strings.Fields(authHeader)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			response.Fail(c, http.StatusUnauthorized, 40101, "invalid authorization header")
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
			response.Fail(c, http.StatusUnauthorized, 40101, "invalid or expired access token")
			c.Abort()
			return
		}

		// 4. 从 JWT Subject 中解析用户 ID
		userID64, err := strconv.ParseUint(claims.Subject, 10, 64)
		if err != nil || userID64 == 0 ||
			uint64(uint(userID64)) != userID64 {
			response.Fail(c, http.StatusUnauthorized, 40101, "invalid token subject")
			c.Abort()
			return
		}

		userID := uint(userID64)

		// 5. 查询用户
		user, err := userRepo.FindByID(userID)
		if err != nil {
			response.Fail(c, http.StatusInternalServerError, 50001, "身份认证失败")
			c.Abort()
			return
		}

		if user == nil {
			response.Fail(c, http.StatusUnauthorized, 40101, "用户不存在")
			c.Abort()
			return
		}

		// 6. 验证 TokenVersion
		if claims.TokenVersion != user.TokenVersion {
			response.Fail(c, http.StatusUnauthorized, 40101, "登录状态已失效，请重新登录")
			c.Abort()
			return
		}

		// 7. 验证 SessionID
		if claims.SessionID == "" {
			response.Fail(c, http.StatusUnauthorized, 40101, "invalid session")
			c.Abort()
			return
		}

		// 更新最后活跃时间
		now := time.Now()

		// 8. 查询 Session
		session, err := sessionRepo.FindActiveBySessionID(
			c.Request.Context(),
			userID,
			claims.SessionID,
			now,
		)

		if err != nil {
			response.Fail(c, http.StatusInternalServerError, 50001, "failed to validate session")
			c.Abort()
			return
		}

		if session == nil {
			response.Fail(c, http.StatusUnauthorized, 40101, "invalid or expired session")
			c.Abort()
			return
		}

		const activityUpdateInterval = 5 * time.Minute

		if now.Sub(session.LastActiveAt) >= activityUpdateInterval {
			updated, err := sessionRepo.TouchLastActive(
				userID,
				claims.SessionID,
				now,
				activityUpdateInterval,
			)

			if err != nil {
				response.Fail(c, http.StatusInternalServerError, 50001, "failed to update session")
				c.Abort()
				return
			}

			if !updated {
				// 可能是其他并发请求已经更新，也可能 Session 已被撤销。
				// 重新查询，确认 Session 仍然有效。
				session, err := sessionRepo.FindActiveBySessionID(
					c.Request.Context(),
					userID,
					claims.SessionID,
					now,
				)

				if err != nil {
					response.Fail(c, http.StatusInternalServerError, 50001, "failed to validate session")
					c.Abort()
					return
				}

				if session == nil {
					response.Fail(c, http.StatusUnauthorized, 40101, "session revoked or expired")
					c.Abort()
					return
				}
			}
		}

		// 12. 保存认证信息到 Gin Context
		// 保存认证信息到 Gin Context
		c.Set(ContextUserIDKey, userID)
		c.Set(ContextSessionIDKey, claims.SessionID)
		c.Set(ContextUserRoleKey, user.Role)

		// 13. 继续执行后续 Handler
		c.Next()
	}
}
