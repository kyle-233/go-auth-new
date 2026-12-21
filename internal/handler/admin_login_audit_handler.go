package handler

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/kyle-233/go-auth-new/internal/service"
	"github.com/kyle-233/go-auth-new/pkg/response"
)

type AdminLoginAuditHandler struct {
	auditService *service.LoginAuditService
}

func NewAdminLoginAuditHandler(
	auditService *service.LoginAuditService,
) *AdminLoginAuditHandler {
	return &AdminLoginAuditHandler{
		auditService: auditService,
	}
}

func (h *AdminLoginAuditHandler) GetLoginAudits(c *gin.Context) {
	page, err := strconv.Atoi(c.DefaultQuery("page", "1"))
	if err != nil || page < 1 {
		response.Fail(c, http.StatusBadRequest, 40001, "invalid page")
		return
	}

	pageSize, err := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	if err != nil || pageSize < 1 || pageSize > 100 {
		response.Fail(c, http.StatusBadRequest, 40002, "invalid page_size")
		return
	}

	filter := service.AdminLoginAuditFilter{
		Event:     c.Query("event"),
		IPAddress: c.Query("ip_address"),
		EmailHash: c.Query("email_hash"),
	}

	if value := c.Query("start_time"); value != "" {
		start, err := time.Parse(time.RFC3339, value)
		if err != nil {
			response.Fail(c, http.StatusBadRequest, 40003, "invalid start_time")
			return
		}
		filter.StartTime = &start
	}

	if value := c.Query("end_time"); value != "" {
		end, err := time.Parse(time.RFC3339, value)
		if err != nil {
			response.Fail(c, http.StatusBadRequest, 40004, "invalid end_time")
			return
		}
		filter.EndTime = &end
	}

	logs, total, err := h.auditService.FindAll(
		c.Request.Context(),
		filter,
		page,
		pageSize,
	)
	if err != nil {
		response.Fail(
			c,
			http.StatusInternalServerError,
			50001,
			"failed to get login audit logs",
		)
		return
	}

	var totalPages int64
	if total > 0 {
		totalPages = (total + int64(pageSize) - 1) / int64(pageSize)
	}

	response.Success(c, gin.H{
		"items":       logs,
		"total":       total,
		"page":        page,
		"page_size":   pageSize,
		"total_pages": totalPages,
	})
}
