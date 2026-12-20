package redis

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

var (
	ErrRefreshTokenNotFound      = errors.New("refresh token not found")
	ErrRefreshTokenUserMismatch  = errors.New("refresh token user mismatch")
	ErrRefreshTokenAlreadyExists = errors.New("refresh token already exists")
	ErrSessionRevoked            = errors.New("session has been revoked")
)

type RefreshTokenStore struct {
	client *goredis.Client
}

func NewRefreshTokenStore(client *goredis.Client) *RefreshTokenStore {
	return &RefreshTokenStore{
		client: client,
	}
}

// Save 保存 Refresh Token，同时建立 User 和 Session 索引。
func (s *RefreshTokenStore) Save(
	ctx context.Context,
	jti string,
	userID uint,
	sessionID string,
	expiration time.Duration,
) error {
	if jti == "" || userID == 0 || sessionID == "" || expiration <= 0 {
		return errors.New("invalid refresh token parameters")
	}

	script := goredis.NewScript(`
		if redis.call("EXISTS", KEYS[4]) == 1 then
				return -1
		end
		local value = ARGV[1] .. "|" .. ARGV[2]

		local created = redis.call(
			"SET",
			KEYS[1],
			value,
			"PX",
			ARGV[3],
			"NX"
		)

		if not created then
			return 0
		end

		redis.call("SADD", KEYS[2], ARGV[4])
		redis.call("SADD", KEYS[3], ARGV[4])

		return 1
	`)

	result, err := script.Run(
		ctx,
		s.client,
		[]string{
			"refresh:" + jti,
			refreshUserKey(userID),
			refreshSessionKey(sessionID),
			revokedSessionKey(sessionID),
		},
		userID,
		sessionID,
		expiration.Milliseconds(),
		jti,
	).Int()

	if err != nil {
		return err
	}

	if result == 0 {
		return ErrRefreshTokenAlreadyExists
	}

	if result == -1 {
		return ErrSessionRevoked
	}

	return nil
}

// GetUserID 根据 JTI 获取用户 ID。
func (s *RefreshTokenStore) GetUserID(
	ctx context.Context,
	jti string,
) (uint, error) {
	value, err := s.client.Get(ctx, "refresh:"+jti).Result()

	if errors.Is(err, goredis.Nil) {
		return 0, ErrRefreshTokenNotFound
	}

	if err != nil {
		return 0, err
	}

	userIDStr, _, ok := strings.Cut(value, "|")
	if !ok {
		return 0, errors.New("invalid refresh token value")
	}

	userID64, err := strconv.ParseUint(userIDStr, 10, 64)
	if err != nil {
		return 0, err
	}

	if userID64 == 0 || uint64(uint(userID64)) != userID64 {
		return 0, errors.New("invalid user id")
	}

	return uint(userID64), nil
}

// Delete 删除指定 Refresh Token 和两个索引。
func (s *RefreshTokenStore) Delete(
	ctx context.Context,
	jti string,
	userID uint,
	sessionID string,
) error {
	if jti == "" || userID == 0 || sessionID == "" {
		return errors.New("invalid refresh token parameters")
	}

	script := goredis.NewScript(`
		local currentValue = redis.call("GET", KEYS[1])

		if not currentValue then
			return 0
		end

		local expectedValue = ARGV[1] .. "|" .. ARGV[2]

		if currentValue ~= expectedValue then
			return -1
		end

		redis.call("DEL", KEYS[1])
		redis.call("SREM", KEYS[2], ARGV[3])
		redis.call("SREM", KEYS[3], ARGV[3])

		return 1
	`)

	result, err := script.Run(
		ctx,
		s.client,
		[]string{
			"refresh:" + jti,
			refreshUserKey(userID),
			refreshSessionKey(sessionID),
		},
		userID,
		sessionID,
		jti,
	).Int()

	if err != nil {
		return err
	}

	switch result {
	case 0:
		return nil
	case -1:
		return ErrRefreshTokenUserMismatch
	default:
		return nil
	}
}

// Rotate 原子轮换 Refresh Token，并检查 Session 状态。
func (s *RefreshTokenStore) Rotate(
	ctx context.Context,
	oldJTI string,
	newJTI string,
	userID uint,
	sessionID string,
	expiration time.Duration,
) error {
	if oldJTI == "" ||
		newJTI == "" ||
		oldJTI == newJTI ||
		userID == 0 ||
		sessionID == "" ||
		expiration <= 0 {
		return errors.New("invalid refresh token rotation parameters")
	}

	script := goredis.NewScript(`
		-- 1. 检查 Session 是否已经撤销
		if redis.call("EXISTS", KEYS[5]) == 1 then
			return -3
		end

		-- 2. 检查旧 Token
		local currentValue = redis.call("GET", KEYS[1])

		if not currentValue then
			return 0
		end

		local expectedValue = ARGV[1] .. "|" .. ARGV[2]

		if currentValue ~= expectedValue then
			return -1
		end

		-- 3. 检查新 Token 是否已存在
		if redis.call("EXISTS", KEYS[2]) == 1 then
			return -2
		end

		-- 4. 删除旧 Token
		redis.call("DEL", KEYS[1])

		-- 5. 创建新 Token
		redis.call(
			"SET",
			KEYS[2],
			expectedValue,
			"PX",
			ARGV[3]
		)

		-- 6. 更新 User 索引
		redis.call("SREM", KEYS[3], ARGV[4])
		redis.call("SADD", KEYS[3], ARGV[5])

		-- 7. 更新 Session 索引
		redis.call("SREM", KEYS[4], ARGV[4])
		redis.call("SADD", KEYS[4], ARGV[5])

		return 1
	`)

	result, err := script.Run(
		ctx,
		s.client,
		[]string{
			"refresh:" + oldJTI,
			"refresh:" + newJTI,
			refreshUserKey(userID),
			refreshSessionKey(sessionID),
			revokedSessionKey(sessionID),
		},
		userID,
		sessionID,
		expiration.Milliseconds(),
		oldJTI,
		newJTI,
	).Int()

	if err != nil {
		return err
	}

	switch result {
	case 0:
		return ErrRefreshTokenNotFound
	case -1:
		return ErrRefreshTokenUserMismatch
	case -2:
		return ErrRefreshTokenAlreadyExists
	case -3:
		return ErrSessionRevoked
	case 1:
		return nil
	default:
		return errors.New("unexpected refresh token rotation result")
	}
}

// RevokeSession 撤销 Session，并删除该 Session 下所有 Refresh Token。
func (s *RefreshTokenStore) RevokeSession(
	ctx context.Context,
	userID uint,
	sessionID string,
	sessionTTL time.Duration,
) error {
	if userID == 0 || sessionID == "" || sessionTTL <= 0 {
		return errors.New("invalid session parameters")
	}

	script := goredis.NewScript(`
		-- 1. 设置 Session 撤销标记
		redis.call(
			"SET",
			KEYS[3],
			"1",
			"PX",
			ARGV[2]
		)

		-- 2. 获取 Session 下所有 Token
		local tokens = redis.call("SMEMBERS", KEYS[1])

		-- 3. 删除 Token 和 User 索引
		for _, jti in ipairs(tokens) do
			local tokenKey = "refresh:" .. jti
			local value = redis.call("GET", tokenKey)

			local expectedValue = ARGV[1] .. "|" .. ARGV[3]

			if value == expectedValue then
				redis.call("DEL", tokenKey)
				redis.call("SREM", KEYS[2], jti)
			end
		end

		-- 4. 删除 Session 索引
		redis.call("DEL", KEYS[1])

		return #tokens
	`)

	return script.Run(
		ctx,
		s.client,
		[]string{
			refreshSessionKey(sessionID),
			refreshUserKey(userID),
			revokedSessionKey(sessionID),
		},
		userID,
		sessionTTL.Milliseconds(),
		sessionID,
	).Err()
}

// RevokeAll 原子撤销用户所有 Session 和 Refresh Token。
func (s *RefreshTokenStore) RevokeAll(
	ctx context.Context,
	userID uint,
	sessionTTLs map[string]time.Duration,
) error {
	if userID == 0 {
		return errors.New("invalid user id")
	}

	// 将 SessionID 和 TTL 转换成 Lua 参数。
	args := []interface{}{
		strconv.FormatUint(uint64(userID), 10),
		0, // Session 数量，稍后填充
	}

	count := 0

	for sessionID, ttl := range sessionTTLs {
		if sessionID == "" || ttl <= 0 {
			continue
		}

		ttlMs := ttl.Milliseconds()
		if ttlMs <= 0 {
			continue
		}

		args = append(args, sessionID, ttlMs)
		count++
	}

	args[1] = count

	script := goredis.NewScript(`
		local userID = ARGV[1]
		local sessionCount = tonumber(ARGV[2])

		-- 1. 为所有 Session 设置撤销标记
		for i = 0, sessionCount - 1 do
			local sessionID = ARGV[3 + i * 2]
			local ttl = tonumber(ARGV[4 + i * 2])

			if ttl and ttl > 0 then
				redis.call(
					"SET",
					"session:revoked:" .. sessionID,
					"1",
					"PX",
					ttl
				)
			end
		end

		-- 2. 获取用户所有 Refresh Token
		local tokens = redis.call("SMEMBERS", KEYS[1])

		-- 3. 删除 Token 和对应的 Session 索引
		for _, jti in ipairs(tokens) do
			local tokenKey = "refresh:" .. jti
			local value = redis.call("GET", tokenKey)

			if value then
				local storedUserID, sessionID =
					string.match(value, "^([^|]+)|(.+)$")

				-- 只处理属于当前用户的 Token
				if storedUserID == userID and sessionID then
					redis.call(
						"SREM",
						"refresh:session:" .. sessionID,
						jti
					)

					redis.call("DEL", tokenKey)
				end
			end
		end

		-- 4. 删除用户索引
		redis.call("DEL", KEYS[1])

		return #tokens
	`)

	return script.Run(
		ctx,
		s.client,
		[]string{
			refreshUserKey(userID),
		},
		args...,
	).Err()
}

func refreshUserKey(userID uint) string {
	return fmt.Sprintf("refresh:user:%d", userID)
}

func refreshSessionKey(sessionID string) string {
	return fmt.Sprintf("refresh:session:%s", sessionID)
}

func revokedSessionKey(sessionID string) string {
	return fmt.Sprintf("session:revoked:%s", sessionID)
}
