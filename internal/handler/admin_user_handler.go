package handler

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/kyle-233/go-auth-new/internal/dto"
	"github.com/kyle-233/go-auth-new/internal/service"
	"github.com/kyle-233/go-auth-new/pkg/response"
	"gorm.io/gorm"
)

type AdminUserHandler struct {
	userService *service.UserService
}

func NewAdminUserHandler(
	userService *service.UserService,
) *AdminUserHandler {
	return &AdminUserHandler{
		userService: userService,
	}
}

// GetUsers 管理员获取用户列表
func (h *AdminUserHandler) GetUsers(c *gin.Context) {
	// 1. 获取分页参数
	page, err := strconv.Atoi(c.DefaultQuery("page", "1"))
	if err != nil || page < 1 {
		response.Fail(c, http.StatusBadRequest, 400, "invalid page")
		return
	}

	pageSize, err := strconv.Atoi(c.DefaultQuery("page_size", "10"))
	if err != nil || pageSize < 1 || pageSize > 100 {
		response.Fail(c, http.StatusBadRequest, 400, "invalid page_size")
		return
	}

	// 2. 查询用户列表
	users, total, err := h.userService.GetUserList(page, pageSize)
	if err != nil {
		response.Fail(
			c,
			http.StatusInternalServerError,
			500,
			"failed to get users",
		)
		return
	}

	// 3. 计算总页数
	totalPages := int((total + int64(pageSize) - 1) / int64(pageSize))

	response.Success(c, gin.H{
		"items":       users,
		"total":       total,
		"page":        page,
		"page_size":   pageSize,
		"total_pages": totalPages,
	})
}

// UpdateUserRole 管理员修改用户角色
func (h *AdminUserHandler) UpdateUserRole(c *gin.Context) {
	// 1. 获取目标用户 ID
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		response.Fail(c, http.StatusBadRequest, 400, "invalid user id")
		return
	}

	// 2. 解析请求参数
	var req dto.UpdateUserRoleRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, http.StatusBadRequest, 400, "invalid request")
		return
	}

	// 3. 修改角色
	err = h.userService.UpdateUserRole(uint(id), req.Role)

	if err != nil {
		switch {
		case errors.Is(err, service.ErrUserNotFound),
			errors.Is(err, gorm.ErrRecordNotFound):
			response.Fail(c, http.StatusNotFound, 404, "user not found")

		case errors.Is(err, service.ErrLastAdmin):
			response.Fail(
				c,
				http.StatusConflict,
				409,
				"cannot demote the last administrator",
			)

		case errors.Is(err, service.ErrInvalidRole),
			errors.Is(err, service.ErrInvalidUserUpdate):
			response.Fail(c, http.StatusBadRequest, 400, "invalid role")

		default:
			response.Fail(
				c,
				http.StatusInternalServerError,
				500,
				"failed to update user role",
			)
		}
		return
	}

	response.SuccessWithMessage(c, "user role updated successfully", nil)
}
