package redis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

type LoginRateLimitStore struct {
	client *goredis.Client
}

func NewLoginRateLimitStore(
	client *goredis.Client,
) *LoginRateLimitStore {
	return &LoginRateLimitStore{
		client: client,
	}
}

// Redis Lua：原子记录登录失败次数。
// 返回值：
// -1：账号已经锁定
//
//	0：尚未达到失败次数
//	1：达到最大失败次数，账号已锁定
var recordLoginFailureScript = goredis.NewScript(`
    -- 已经锁定，不重复增加等级
    if redis.call("EXISTS", KEYS[2]) == 1 then
        return -1
    end

    -- 增加失败次数
    local count = redis.call("INCR", KEYS[1])

    if count == 1 then
        redis.call("PEXPIRE", KEYS[1], ARGV[1])
    end

    -- 未达到失败阈值
    if count < tonumber(ARGV[2]) then
        return 0
    end

    -- 达到失败阈值，增加锁定等级
    local level = redis.call("INCR", KEYS[3])

    -- 首次创建等级时设置过期时间
    if level == 1 then
        redis.call("PEXPIRE", KEYS[3], ARGV[5])
    end

    -- 计算渐进锁定时间
    local baseDuration = tonumber(ARGV[3])
    local maxDuration = tonumber(ARGV[4])

    local lockDuration = baseDuration

		for i = 2, level do
				if lockDuration >= maxDuration / 2 then
						lockDuration = maxDuration
						break
				end

				lockDuration = lockDuration * 2
		end

		if lockDuration > maxDuration then
				lockDuration = maxDuration
		end

    if lockDuration > maxDuration then
        lockDuration = maxDuration
    end

    -- 设置锁定状态
    redis.call(
        "SET",
        KEYS[2],
        tostring(level),
        "PX",
        math.floor(lockDuration)
    )

    -- 清理失败次数
    redis.call("DEL", KEYS[1])

    return 1
`)

// Redis Lua：原子检查并递增 IP 请求次数。
// 返回 1 表示允许，0 表示超出限制。
var checkLoginIPScript = goredis.NewScript(`
	local count = redis.call("INCR", KEYS[1])

	if count == 1 then
		redis.call("PEXPIRE", KEYS[1], ARGV[1])
	end

	if count > tonumber(ARGV[2]) then
		return 0
	end

	return 1
`)

// IsLocked 检查账号是否处于锁定状态。
func (s *LoginRateLimitStore) IsLocked(
	ctx context.Context,
	email string,
) (bool, time.Duration, error) {
	key := loginLockKey(email)

	ttl, err := s.client.PTTL(ctx, key).Result()
	if err != nil {
		return false, 0, err
	}

	if ttl <= 0 {
		return false, 0, nil
	}

	return true, ttl, nil
}

// RecordFailure 记录一次登录失败。
//
// 返回 locked：本次调用结束时账号是否已被锁定。
func (s *LoginRateLimitStore) RecordFailure(
	ctx context.Context,
	email string,
	maxFailures int,
	failureWindow time.Duration,
	baseLockDuration time.Duration,
	maxLockDuration time.Duration,
	lockLevelTTL time.Duration,
) (bool, error) {
	if maxFailures <= 0 ||
		failureWindow <= 0 ||
		baseLockDuration <= 0 ||
		maxLockDuration < baseLockDuration ||
		lockLevelTTL <= 0 {
		return false, errors.New("invalid login rate limit configuration")
	}

	result, err := recordLoginFailureScript.Run(
		ctx,
		s.client,
		[]string{
			loginFailureKey(email),
			loginLockKey(email),
			loginLockLevelKey(email),
		},
		failureWindow.Milliseconds(),
		maxFailures,
		baseLockDuration.Milliseconds(),
		maxLockDuration.Milliseconds(),
		lockLevelTTL.Milliseconds(),
	).Int64()

	if err != nil {
		return false, err
	}

	// -1：账号已经处于锁定状态
	//  0：尚未达到失败阈值
	//  1：本次触发了锁定
	return result == -1 || result == 1, nil
}

// ResetFailures 登录成功后清除失败次数和锁定记录。
func (s *LoginRateLimitStore) ResetFailures(
	ctx context.Context,
	email string,
) error {
	return s.client.Del(
		ctx,
		loginFailureKey(email),
		loginLockKey(email),
		loginLockLevelKey(email),
	).Err()
}

// CheckIPLimit 检查 IP 是否允许继续尝试登录。
//
// true：允许。
// false：超过限制。
func (s *LoginRateLimitStore) CheckIPLimit(
	ctx context.Context,
	ip string,
	maxAttempts int,
	window time.Duration,
) (bool, error) {
	if maxAttempts <= 0 || window <= 0 {
		return false, errors.New("invalid IP rate limit configuration")
	}

	if net.ParseIP(ip) == nil {
		return false, errors.New("invalid IP address")
	}

	result, err := checkLoginIPScript.Run(
		ctx,
		s.client,
		[]string{loginIPKey(ip)},
		window.Milliseconds(),
		maxAttempts,
	).Int()

	if err != nil {
		return false, err
	}

	return result == 1, nil
}

// 对邮箱进行 SHA-256 哈希。
func loginEmailHash(email string) string {
	email = strings.ToLower(strings.TrimSpace(email))

	hash := sha256.Sum256([]byte(email))

	return hex.EncodeToString(hash[:])
}

// 对 IP 进行 SHA-256 哈希。
func loginIPHash(ip string) string {
	hash := sha256.Sum256([]byte(ip))

	return hex.EncodeToString(hash[:])
}

func loginFailureKey(email string) string {
	return "login:failure:" + loginEmailHash(email)
}

func loginLockKey(email string) string {
	return "login:lock:" + loginEmailHash(email)
}

func loginIPKey(ip string) string {
	return "login:ip:" + loginIPHash(ip)
}

func loginLockLevelKey(email string) string {
	return "login:lock:level:" + loginEmailHash(email)
}
