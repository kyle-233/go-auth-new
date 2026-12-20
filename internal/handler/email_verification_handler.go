package handler

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kyle-233/go-auth-new/internal/dto"
	"github.com/kyle-233/go-auth-new/internal/service"
	"github.com/kyle-233/go-auth-new/pkg/response"
)

type EmailVerificationHandler struct {
	emailVerificationService *service.EmailVerificationService
}

func NewEmailVerificationHandler(
	emailVerificationService *service.EmailVerificationService,
) *EmailVerificationHandler {
	return &EmailVerificationHandler{
		emailVerificationService: emailVerificationService,
	}
}

func (h *EmailVerificationHandler) VerifyEmail(c *gin.Context) {
	var req dto.VerifyEmailRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, http.StatusBadRequest, 40001, "invalid request")
		return
	}

	err := h.emailVerificationService.VerifyEmail(
		req.Token,
	)

	if err != nil {
		switch {
		case errors.Is(err, service.ErrEmailVerificationTokenInvalid):
			response.Fail(c, http.StatusBadRequest, 40002, "invalid verification token")

		case errors.Is(err, service.ErrEmailVerificationTokenExpired):
			response.Fail(c, http.StatusBadRequest, 40003, "verification token expired")

		default:
			response.Fail(c, http.StatusInternalServerError, 50001, "failed to verify email")
		}
		return
	}

	response.SuccessWithMessage(
		c,
		"email verified successfully",
		nil,
	)
}

func (h *EmailVerificationHandler) ResendVerificationEmail(c *gin.Context) {
	var req dto.ResendVerificationEmailRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, 400, 40001, "invalid request")
		return
	}

	if err := h.emailVerificationService.ResendVerificationEmail(c.Request.Context(), req.Email); err != nil {
		if errors.Is(err, service.ErrEmailVerificationTooFrequent) {
			response.SuccessWithMessage(
				c,
				"如果该邮箱已注册且尚未验证，验证邮件将发送至该邮箱",
				nil,
			)
			return
		}

		response.Fail(c, 500, 50001, "failed to send verification email")
		return
	}

	response.SuccessWithMessage(
		c,
		"如果该邮箱已注册且尚未验证，验证邮件将发送至该邮箱",
		nil,
	)
}
