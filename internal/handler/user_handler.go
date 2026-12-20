package handler

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/kyle-233/go-auth-new/internal/dto"
	"github.com/kyle-233/go-auth-new/internal/middleware"
	"github.com/kyle-233/go-auth-new/internal/service"
	"github.com/kyle-233/go-auth-new/pkg/response"
)

type UserHandler struct {
	userService *service.UserService
}

func NewUserHandler(userService *service.UserService) *UserHandler {
	return &UserHandler{
		userService: userService,
	}
}

// GET /api/v1/users/:id
func (h *UserHandler) GetUserByID(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		response.Fail(c, http.StatusBadRequest, 40001, "invalid user ID")
		return
	}

	user, err := h.userService.GetUserByID(uint(id))
	if err != nil {
		if errors.Is(err, service.ErrUserNotFound) {
			response.Fail(c, http.StatusNotFound, 40401, "user not found")
			return
		}

		response.Fail(c, http.StatusInternalServerError, 50001, "failed to get user")
		return
	}

	response.Success(c, user)
}

// GET /api/v1/users
func (h *UserHandler) GetUserList(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "10"))

	users, total, err := h.userService.GetUserList(page, pageSize)
	if err != nil {
		response.Fail(c, http.StatusInternalServerError, 50001, "failed to get users")
		return
	}

	data := gin.H{
		"list": users,
		"pagination": gin.H{
			"page":      max(page, 1),
			"page_size": min(max(pageSize, 1), 100),
			"total":     total,
		},
	}

	response.Success(c, data)
}

// GetMe 获取当前登录用户信息
func (h *UserHandler) GetMe(c *gin.Context) {
	// 1. 从 Gin Context 获取 userID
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
	user, err := h.userService.GetCurrentUser(userID)
	if err != nil {
		if errors.Is(err, service.ErrUserNotFound) {
			response.Fail(
				c,
				http.StatusNotFound,
				40401,
				"user not found",
			)
			return
		}

		response.Fail(
			c,
			http.StatusInternalServerError,
			50001,
			"failed to get user information",
		)
		return
	}

	// 3. 返回用户信息
	response.Success(c, user)
}

// UpdateMe 更新当前登录用户资料
func (h *UserHandler) UpdateMe(c *gin.Context) {
	// 1. 获取当前用户 ID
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

	// 2. 解析请求参数
	var req dto.UpdateUserRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(
			c,
			http.StatusBadRequest,
			40001,
			"invalid request body",
		)
		return
	}

	// 3. 调用 Service
	user, err := h.userService.UpdateUser(userID, req)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrUserNotFound):
			response.Fail(
				c,
				http.StatusNotFound,
				40401,
				"user not found",
			)

		case errors.Is(err, service.ErrNicknameExists):
			response.Fail(
				c,
				http.StatusConflict,
				40901,
				"nickname already exists",
			)

		case errors.Is(err, service.ErrInvalidUserUpdate):
			response.Fail(
				c,
				http.StatusBadRequest,
				40001,
				"invalid user update",
			)

		default:
			response.Fail(
				c,
				http.StatusInternalServerError,
				50001,
				"failed to update user",
			)
		}

		return
	}

	// 4. 返回更新后的用户信息
	response.Success(c, user)
}

// ChangePassword 修改当前用户密码
func (h *UserHandler) ChangePassword(c *gin.Context) {
	// 1. 获取当前用户 ID
	userID, ok := getCurrentUserID(c)
	if !ok {
		response.Fail(
			c,
			http.StatusUnauthorized,
			40101,
			"unauthorized",
		)
		return
	}

	// 2. 解析请求参数
	var req dto.ChangePasswordRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(
			c,
			http.StatusBadRequest,
			40001,
			"invalid request parameters",
		)
		return
	}

	// 3. 调用 Service
	err := h.userService.ChangePassword(
		c.Request.Context(),
		userID,
		req,
	)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrUserNotFound):
			response.Fail(
				c,
				http.StatusNotFound,
				40401,
				"user not found",
			)

		case errors.Is(err, service.ErrInvalidOldPassword):
			response.Fail(
				c,
				http.StatusBadRequest,
				40002,
				"incorrect current password",
			)

		case errors.Is(err, service.ErrPasswordTooLong):
			response.Fail(
				c,
				http.StatusBadRequest,
				40003,
				"password exceeds 72 bytes",
			)

		case errors.Is(err, service.ErrPasswordMismatch):
			response.Fail(
				c,
				http.StatusBadRequest,
				40004,
				"password confirmation does not match",
			)

		case errors.Is(err, service.ErrPasswordSameAsOld):
			response.Fail(
				c,
				http.StatusBadRequest,
				40005,
				"new password must differ from current password",
			)

		case errors.Is(err, service.ErrPasswordTooShort):
			response.Fail(
				c,
				http.StatusBadRequest,
				40006,
				"password must be at least 8 characters",
			)

		default:
			response.Fail(
				c,
				http.StatusInternalServerError,
				50001,
				"failed to change password",
			)
		}
		return
	}

	response.SuccessWithMessage(
		c,
		"password changed successfully",
		nil,
	)
}

func getCurrentUserID(c *gin.Context) (uint, bool) {
	value, exists := c.Get(middleware.ContextUserIDKey)
	if !exists {
		return 0, false
	}

	userID, ok := value.(uint)
	if !ok || userID == 0 {
		return 0, false
	}

	return userID, true
}
