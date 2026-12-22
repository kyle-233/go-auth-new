package dto

type SendEmailChangeVerificationRequest struct {
	Email string `json:"email" binding:"required,email,max=255"`
}

type ConfirmEmailChangeRequest struct {
	Token string `json:"token" binding:"required"`
}
