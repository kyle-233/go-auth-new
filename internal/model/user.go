package model

import "time"

const (
	UserRoleUser  = "user"
	UserRoleAdmin = "admin"
)

type User struct {
	ID           uint   `gorm:"primaryKey" json:"id"`
	Nickname     string `gorm:"size:64;not null;uniqueIndex" json:"nickname"`
	Email        string `gorm:"size:255;not null;uniqueIndex" json:"email"`
	Password     string `gorm:"size:255;not null" json:"-"`
	TokenVersion int    `gorm:"not null;default:1" json:"-"`

	Role string `gorm:"size:20;not null;default:user;index" json:"role"`

	Avatar string `gorm:"size:500" json:"avatar"`

	EmailVerified   bool       `gorm:"not null;default:false" json:"email_verified"`
	EmailVerifiedAt *time.Time `json:"email_verified_at"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
