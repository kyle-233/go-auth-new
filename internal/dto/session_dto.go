package dto

import "time"

type CreateSessionRequest struct {
	UserID     uint
	DeviceName string
	UserAgent  string
	IPAddress  string
}

type SessionResponse struct {
	SessionID    string    `json:"session_id"`
	DeviceName   string    `json:"device_name"`
	IPAddress    string    `json:"ip_address"`
	LastActiveAt time.Time `json:"last_active_at"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	IsCurrent    bool      `json:"is_current"`
}
