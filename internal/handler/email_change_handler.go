package handler

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/kyle-233/go-auth-new/internal/dto"
	"github.com/kyle-233/go-auth-new/internal/middleware"
	"github.com/kyle-233/go-auth-new/internal/service"
	"github.com/kyle-233/go-auth-new/pkg/response"
)

type EmailChangeHandler struct {
	emailVerificationService *service.EmailVerificationService
}

func NewEmailChangeHandler(
	emailVerificationService *service.EmailVerificationService,
) *EmailChangeHandler {
	return &EmailChangeHandler{
		emailVerificationService: emailVerificationService,
	}
}

// SendVerification 发送邮箱更换验证邮件
func (h *EmailChangeHandler) SendVerification(c *gin.Context) {
	var req dto.SendEmailChangeVerificationRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, http.StatusBadRequest, 40001, "invalid request")
		return
	}

	// 获取当前登录用户 ID
	userIDValue, exists := c.Get(middleware.ContextUserIDKey)
	if !exists {
		response.Fail(c, http.StatusUnauthorized, 40101, "unauthorized")
		return
	}

	userID, ok := userIDValue.(uint)
	if !ok || userID == 0 {
		response.Fail(c, http.StatusUnauthorized, 40101, "invalid user identity")
		return
	}

	err := h.emailVerificationService.SendEmailChangeVerification(
		c.Request.Context(),
		userID,
		req.Email,
	)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrEmailVerificationNotFound):
			response.Fail(c, http.StatusNotFound, 40401, "user not found")

		case errors.Is(err, service.ErrEmailSameAsCurrent):
			response.Fail(c, http.StatusBadRequest, 40002, "new email is the same as current email")

		case errors.Is(err, service.ErrEmailAlreadyInUse):
			response.Fail(c, http.StatusConflict, 40901, "email is already in use")

		case errors.Is(err, service.ErrEmailVerificationTooFrequent):
			response.Fail(c, http.StatusTooManyRequests, 42901, "too many requests")

		default:
			response.Fail(c, http.StatusInternalServerError, 50001, "failed to send verification email")
		}

		return
	}

	response.SuccessWithMessage(
		c,
		"verification email sent successfully",
		nil,
	)
}

// Confirm 确认更换邮箱
func (h *EmailChangeHandler) Confirm(c *gin.Context) {
	var req dto.ConfirmEmailChangeRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		response.Fail(c, http.StatusBadRequest, 40001, "invalid request")
		return
	}

	err := h.emailVerificationService.ConfirmEmailChange(
		c.Request.Context(),
		req.Token,
	)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrEmailVerificationTokenInvalid):
			response.Fail(c, http.StatusBadRequest, 40003, "invalid verification token")

		case errors.Is(err, service.ErrEmailVerificationTokenExpired):
			response.Fail(c, http.StatusBadRequest, 40004, "verification token expired")

		case errors.Is(err, service.ErrEmailAlreadyInUse):
			response.Fail(c, http.StatusConflict, 40901, "email is already in use")

		default:
			response.Fail(c, http.StatusInternalServerError, 50001, "failed to change email")
		}

		return
	}

	response.SuccessWithMessage(
		c,
		"email changed successfully",
		nil,
	)
}
