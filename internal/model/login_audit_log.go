package model

import "time"

// 登录审计事件类型
const (
	LoginAuditSuccess              = "login_success"
	LoginAuditFailed               = "login_failed"
	LoginAuditAccountLocked        = "account_locked"
	LoginAuditIPLimited            = "ip_rate_limited"
	LoginAuditRateLimitUnavailable = "rate_limit_unavailable"
)

type LoginAuditLog struct {
	ID uint `gorm:"primaryKey" json:"id"`

	// 用户 ID，登录失败时可能不存在
	UserID *uint `gorm:"index" json:"user_id"`

	// 邮箱 SHA-256 Hash，不存储明文邮箱
	EmailHash string `gorm:"type:char(64);not null;index" json:"-"`

	// 审计事件类型
	Event string `gorm:"type:varchar(64);not null;index" json:"event"`

	// 客户端 IP
	IPAddress string `gorm:"type:varchar(45);not null;index" json:"ip_address"`

	// User-Agent
	UserAgent string `gorm:"type:varchar(512)" json:"user_agent"`

	// 设备名称
	DeviceName string `gorm:"type:varchar(128)" json:"device_name"`

	// 锁定等级，非锁定事件为 0
	LockLevel int `gorm:"default:0" json:"lock_level"`

	// 锁定时长，单位秒
	LockDuration int64 `gorm:"default:0" json:"lock_duration"`

	CreatedAt time.Time `gorm:"index" json:"created_at"`
}
