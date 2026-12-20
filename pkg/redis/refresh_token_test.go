package redis

import (
	"context"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/stretchr/testify/require"
)

func TestRefreshTokenStore(t *testing.T) {
	client := goredis.NewClient(&goredis.Options{
		Addr: "127.0.0.1:6379",
	})
	defer client.Close()

	ctx := context.Background()

	store := NewRefreshTokenStore(client)

	jti := "test-refresh-123"
	userID := uint(1001)

	sessionID := "test-session-123"

	// 保存
	err := store.Save(
		ctx,
		jti,
		userID,
		sessionID,
		time.Minute,
	)
	require.NoError(t, err)

	// 查询
	actualUserID, err := store.GetUserID(ctx, jti)
	require.NoError(t, err)
	require.Equal(t, userID, actualUserID)

	// 删除
	err = store.Delete(ctx, jti, userID, sessionID)
	require.NoError(t, err)

	// 再次查询应该不存在
	_, err = store.GetUserID(ctx, jti)
	require.ErrorIs(t, err, ErrRefreshTokenNotFound)
}
