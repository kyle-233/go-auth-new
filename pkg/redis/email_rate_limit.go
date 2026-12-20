package redis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

type EmailRateLimitStore struct {
	client *goredis.Client
}

func NewEmailRateLimitStore(client *goredis.Client) *EmailRateLimitStore {
	return &EmailRateLimitStore{
		client: client,
	}
}

// Allow 判断邮箱是否可以发送验证邮件。
// true：允许发送；false：处于频率限制中。
func (s *EmailRateLimitStore) Allow(
	ctx context.Context,
	email string,
	expiration time.Duration,
) (bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))

	// 对邮箱进行哈希，避免直接将邮箱地址放入 Redis Key。
	hash := sha256.Sum256([]byte(email))
	key := "email:verification:resend:" + hex.EncodeToString(hash[:])

	return s.client.SetNX(ctx, key, "1", expiration).Result()
}
