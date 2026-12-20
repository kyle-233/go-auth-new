package handler

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/kyle-233/go-auth-new/internal/dto"
	"github.com/kyle-233/go-auth-new/internal/service"
	"github.com/kyle-233/go-auth-new/pkg/response"
)

type PasswordResetHandler struct {
	passwordResetService *service.PasswordResetService
}

func NewPasswordResetHandler(
	passwordResetService *service.PasswordResetService,
) *PasswordResetHandler {
	return &PasswordResetHandler{
		passwordResetService: passwordResetService,
	}
}

// RequestPasswordReset 请求发送密码重置邮件
func (h *PasswordResetHandler) RequestPasswordReset(c *gin.Context) {
	var req dto.RequestPasswordResetRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, http.StatusBadRequest, 40001, "请求参数错误")
		return
	}

	if err := h.passwordResetService.RequestPasswordReset(c.Request.Context(), req.Email); err != nil {
		if errors.Is(err, service.ErrPasswordResetTooFrequent) {
			response.Fail(
				c,
				http.StatusTooManyRequests,
				42901,
				"请求过于频繁，请稍后再试",
			)
			return
		}

		response.Fail(
			c,
			http.StatusInternalServerError,
			50001,
			"密码重置邮件发送失败",
		)
		return
	}

	// 不暴露邮箱是否注册，避免邮箱枚举
	response.SuccessWithMessage(
		c,
		"如果该邮箱已注册，你将收到密码重置邮件",
		nil,
	)
}

// ResetPassword 使用 Token 重置密码
func (h *PasswordResetHandler) ResetPassword(c *gin.Context) {
	var req dto.ResetPasswordRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, http.StatusBadRequest, 40001, "请求参数错误")
		return
	}

	err := h.passwordResetService.ResetPassword(
		c.Request.Context(),
		req.Token,
		req.NewPassword,
		req.ConfirmPassword,
	)

	if err != nil {
		switch {
		case errors.Is(err, service.ErrPasswordResetTokenInvalid):
			response.Fail(c, http.StatusBadRequest, 40001, "密码重置 Token 无效")
		case errors.Is(err, service.ErrPasswordResetTokenExpired):
			response.Fail(c, http.StatusBadRequest, 40002, "密码重置 Token 已过期")
		case errors.Is(err, service.ErrPasswordTooShort):
			response.Fail(c, http.StatusBadRequest, 40003, "密码长度不能少于 8 位")
		case errors.Is(err, service.ErrPasswordTooLong):
			response.Fail(c, http.StatusBadRequest, 40004, "密码长度不能超过 bcrypt 限制")
		case errors.Is(err, service.ErrPasswordConfirmationMismatch):
			response.Fail(c, http.StatusBadRequest, 40005, "两次输入的密码不一致")
		default:
			response.Fail(c, http.StatusInternalServerError, 50001, "密码重置失败")
		}
		return
	}

	response.SuccessWithMessage(c, "密码重置成功，请使用新密码登录", nil)
}
