package redis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

type PasswordResetRateLimitStore struct {
	client *goredis.Client
}

func NewPasswordResetRateLimitStore(
	client *goredis.Client,
) *PasswordResetRateLimitStore {
	return &PasswordResetRateLimitStore{
		client: client,
	}
}

// Allow 判断邮箱是否允许再次请求密码重置邮件
func (s *PasswordResetRateLimitStore) Allow(
	ctx context.Context,
	email string,
	expiration time.Duration,
) (bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))

	hash := sha256.Sum256([]byte(email))
	emailHash := hex.EncodeToString(hash[:])

	key := "email:password_reset:request:" + emailHash

	return s.client.SetNX(
		ctx,
		key,
		1,
		expiration,
	).Result()
}
