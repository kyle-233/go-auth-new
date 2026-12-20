package handler

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kyle-233/go-auth-new/internal/middleware"
	"github.com/kyle-233/go-auth-new/internal/service"
	"github.com/kyle-233/go-auth-new/pkg/response"
)

type SessionHandler struct {
	sessionService *service.SessionService
}

func NewSessionHandler(
	sessionService *service.SessionService,
) *SessionHandler {
	return &SessionHandler{
		sessionService: sessionService,
	}
}

// 获取当前用户的登录设备
func (h *SessionHandler) GetSessions(c *gin.Context) {
	// 1. 获取当前用户 ID
	userIDValue, exists := c.Get(middleware.ContextUserIDKey)
	if !exists {
		response.Fail(c, http.StatusUnauthorized, 40101, "unauthorized")
		return
	}

	userID, ok := userIDValue.(uint)
	if !ok || userID == 0 {
		response.Fail(c, http.StatusUnauthorized, 40101, "invalid user")
		return
	}

	// 2. 获取当前 Session ID
	sessionIDValue, exists := c.Get(middleware.ContextSessionIDKey)
	if !exists {
		response.Fail(c, http.StatusUnauthorized, 40101, "invalid session")
		return
	}

	currentSessionID, ok := sessionIDValue.(string)
	if !ok || currentSessionID == "" {
		response.Fail(c, http.StatusUnauthorized, 40101, "invalid session")
		return
	}

	// 3. 查询用户有效 Session
	sessions, err := h.sessionService.GetUserSessions(
		userID,
		currentSessionID,
	)
	if err != nil {
		response.Fail(c, http.StatusInternalServerError, 50001, "failed to get sessions")
		return
	}

	response.Success(c, sessions)
}

// 撤销指定登录设备
func (h *SessionHandler) RevokeSession(c *gin.Context) {
	// 1. 获取当前用户 ID
	userIDValue, exists := c.Get(middleware.ContextUserIDKey)
	if !exists {
		response.Fail(c, http.StatusUnauthorized, 40101, "unauthorized")
		return
	}

	userID, ok := userIDValue.(uint)
	if !ok || userID == 0 {
		response.Fail(c, http.StatusUnauthorized, 40101, "invalid user")
		return
	}

	// 2. 获取目标 Session ID
	sessionID := c.Param("sessionID")
	if sessionID == "" {
		response.Fail(c, http.StatusBadRequest, 40001, "session ID is required")
		return
	}

	// 3. 撤销 Session
	err := h.sessionService.RevokeSession(
		c.Request.Context(),
		userID,
		sessionID,
	)
	if err != nil {
		if errors.Is(err, service.ErrSessionNotFound) ||
			errors.Is(err, service.ErrSessionRevoked) ||
			errors.Is(err, service.ErrInvalidSession) {
			response.Fail(c, http.StatusNotFound, 40401, "session not found")
			return
		}

		response.Fail(c, http.StatusInternalServerError, 50001, "failed to revoke session")
		return
	}

	response.SuccessWithMessage(c, "session revoked successfully", nil)
}
