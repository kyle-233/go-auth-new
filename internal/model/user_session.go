package model

import "time"

type UserSession struct {
	ID uint `gorm:"primaryKey" json:"id"`

	// 公开的会话唯一标识
	SessionID string `gorm:"size:64;uniqueIndex;not null" json:"session_id"`

	// 所属用户
	UserID uint `gorm:"not null;index" json:"user_id"`

	// 设备名称
	DeviceName string `gorm:"size:100" json:"device_name"`

	// 浏览器 User-Agent
	UserAgent string `gorm:"type:text" json:"user_agent"`

	// 登录 IP
	IPAddress string `gorm:"size:45" json:"ip_address"`

	// 最后活跃时间
	LastActiveAt time.Time `gorm:"not null" json:"last_active_at"`

	// Session 过期时间
	ExpiresAt time.Time `gorm:"not null;index" json:"expires_at"`

	// 撤销时间，nil 表示未撤销
	RevokedAt *time.Time `json:"revoked_at"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
