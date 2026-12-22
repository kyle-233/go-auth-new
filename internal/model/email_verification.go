package model

import "time"

const (
	EmailVerificationPurposeRegister = "register"
	EmailVerificationPurposeChange   = "change"
)

type EmailVerification struct {
	ID        uint      `gorm:"primaryKey"`
	UserID    uint      `gorm:"not null;index"`
	Email     string    `gorm:"size:255;not null;index"`
	Purpose   string    `gorm:"size:20;not null;index"`
	TokenHash string    `gorm:"size:64;not null;uniqueIndex"`
	ExpiresAt time.Time `gorm:"not null;index"`
	UsedAt    *time.Time
	CreatedAt time.Time
}
