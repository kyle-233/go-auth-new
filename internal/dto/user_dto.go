package dto

type UpdateUserRequest struct {
	Nickname *string `json:"nickname" binding:"omitempty,min=2,max=64"`
	Avatar   *string `json:"avatar" binding:"omitempty,max=500"`
}

type ChangePasswordRequest struct {
	OldPassword     string `json:"old_password" binding:"required"`
	NewPassword     string `json:"new_password" binding:"required,min=8"`
	ConfirmPassword string `json:"confirm_password" binding:"required"`
}
