package handler

import (
	"math"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/kyle-233/go-auth-new/internal/service"
	"github.com/kyle-233/go-auth-new/pkg/response"
)

type LoginAuditHandler struct {
	loginAuditService *service.LoginAuditService
}

func NewLoginAuditHandler(
	loginAuditService *service.LoginAuditService,
) *LoginAuditHandler {
	return &LoginAuditHandler{
		loginAuditService: loginAuditService,
	}
}

// GetMyLoginAudits 获取当前用户的登录审计记录
func (h *LoginAuditHandler) GetMyLoginAudits(c *gin.Context) {
	// 1. 获取当前登录用户 ID
	userIDValue, exists := c.Get("userID")
	if !exists {
		response.Fail(c, http.StatusUnauthorized, 40101, "unauthorized")
		return
	}

	userID, ok := userIDValue.(uint)
	if !ok || userID == 0 {
		response.Fail(c, http.StatusUnauthorized, 40101, "invalid user ID")
		return
	}

	// 2. 解析分页参数
	page, err := strconv.Atoi(c.DefaultQuery("page", "1"))
	if err != nil || page < 1 {
		response.Fail(c, http.StatusBadRequest, 40001, "invalid page")
		return
	}

	pageSize, err := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if err != nil || pageSize < 1 || pageSize > 100 {
		response.Fail(c, http.StatusBadRequest, 40001, "invalid page_size")
		return
	}

	// 3. 查询登录记录
	logs, total, err := h.loginAuditService.FindByUserID(
		c.Request.Context(),
		userID,
		page,
		pageSize,
	)
	if err != nil {
		response.Fail(c, http.StatusInternalServerError, 50001, "failed to get login audit logs")
		return
	}

	// 4. 返回分页数据
	totalPages := int64(math.Ceil(float64(total) / float64(pageSize)))

	response.Success(c, gin.H{
		"items":       logs,
		"total":       total,
		"page":        page,
		"page_size":   pageSize,
		"total_pages": totalPages,
	})
}
