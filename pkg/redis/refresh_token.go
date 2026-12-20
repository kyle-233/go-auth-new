package redis

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

var ErrRefreshTokenNotFound = errors.New("refresh token not found")
var ErrRefreshTokenUserMismatch = errors.New("refresh token user mismatch")
var ErrRefreshTokenAlreadyExists = errors.New("refresh token already exists")

type RefreshTokenStore struct {
	client *goredis.Client
}

func NewRefreshTokenStore(client *goredis.Client) *RefreshTokenStore {
	return &RefreshTokenStore{
		client: client,
	}
}

func (s *RefreshTokenStore) Save(
	ctx context.Context,
	jti string,
	userID uint,
	expiration time.Duration,
) error {
	if jti == "" || userID == 0 || expiration <= 0 {
		return errors.New("invalid refresh token parameters")
	}

	script := goredis.NewScript(`
        local created = redis.call(
            "SET",
            KEYS[1],
            ARGV[1],
            "PX",
            ARGV[3],
            "NX"
        )

        if not created then
            return 0
        end

        redis.call("SADD", KEYS[2], ARGV[2])
        redis.call("PEXPIRE", KEYS[2], ARGV[3])

        return 1
    `)

	result, err := script.Run(
		ctx,
		s.client,
		[]string{
			"refresh:" + jti,
			refreshUserKey(userID),
		},
		userID,
		jti,
		expiration.Milliseconds(),
	).Int()

	if err != nil {
		return err
	}

	if result == 0 {
		return ErrRefreshTokenAlreadyExists
	}

	return nil
}

func (s *RefreshTokenStore) GetUserID(
	ctx context.Context,
	jti string,
) (uint, error) {
	key := fmt.Sprintf("refresh:%s", jti)

	value, err := s.client.Get(ctx, key).Result()

	if errors.Is(err, goredis.Nil) {
		return 0, ErrRefreshTokenNotFound
	}

	if err != nil {
		return 0, err
	}

	userID, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, err
	}

	if userID == 0 || uint64(uint(userID)) != userID {
		return 0, errors.New("invalid user id")
	}

	return uint(userID), nil
}

func (s *RefreshTokenStore) Delete(
	ctx context.Context,
	jti string,
	userID uint,
) error {
	if jti == "" || userID == 0 {
		return errors.New("invalid refresh token parameters")
	}

	script := goredis.NewScript(`
		local currentUserID = redis.call("GET", KEYS[1])

		if not currentUserID then
			return 0
		end

		if currentUserID ~= ARGV[1] then
			return -1
		end

		redis.call("DEL", KEYS[1])
		redis.call("SREM", KEYS[2], ARGV[2])

		return 1
	`)

	result, err := script.Run(
		ctx,
		s.client,
		[]string{
			"refresh:" + jti,
			refreshUserKey(userID),
		},
		userID,
		jti,
	).Int()

	if err != nil {
		return err
	}

	switch result {
	case 0:
		return nil // 已经不存在，视为退出成功
	case -1:
		return ErrRefreshTokenUserMismatch
	default:
		return nil
	}
}

func (s *RefreshTokenStore) Rotate(
	ctx context.Context,
	oldJTI string,
	newJTI string,
	userID uint,
	expiration time.Duration,
) error {
	if oldJTI == "" ||
		newJTI == "" ||
		oldJTI == newJTI ||
		userID == 0 ||
		expiration <= 0 {
		return errors.New("invalid refresh token rotation parameters")
	}

	script := goredis.NewScript(`
        local currentUserID = redis.call("GET", KEYS[1])

        if not currentUserID then
            return 0
        end

        if currentUserID ~= ARGV[1] then
            return -1
        end

        if redis.call("EXISTS", KEYS[2]) == 1 then
            return -2
        end

        redis.call("DEL", KEYS[1])

        redis.call(
            "SET",
            KEYS[2],
            ARGV[1],
            "PX",
            ARGV[3]
        )

        redis.call("SREM", KEYS[3], ARGV[2])
        redis.call("SADD", KEYS[3], ARGV[4])
        redis.call("PEXPIRE", KEYS[3], ARGV[3])

        return 1
    `)

	result, err := script.Run(
		ctx,
		s.client,
		[]string{
			"refresh:" + oldJTI,
			"refresh:" + newJTI,
			refreshUserKey(userID),
		},
		userID,
		oldJTI,
		expiration.Milliseconds(),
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
	case 1:
		return nil
	default:
		return errors.New("unexpected refresh token rotation result")
	}
}

func refreshUserKey(userID uint) string {
	return fmt.Sprintf("refresh:user:%d", userID)
}

func (s *RefreshTokenStore) RevokeAll(
	ctx context.Context,
	userID uint,
) error {
	if userID == 0 {
		return errors.New("invalid user id")
	}
	script := goredis.NewScript(`
        local tokens = redis.call("SMEMBERS", KEYS[1])

        for _, jti in ipairs(tokens) do
            redis.call("DEL", "refresh:" .. jti)
        end

        redis.call("DEL", KEYS[1])

        return #tokens
    `)

	return script.Run(
		ctx,
		s.client,
		[]string{refreshUserKey(userID)},
	).Err()
}
