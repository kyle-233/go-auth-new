package repository

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/kyle-233/go-auth-new/internal/model"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func setupTestDB(t *testing.T) *gorm.DB {
	t.Helper()

	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_DSN is not configured")
	}

	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	require.NoError(t, err)

	sqlDB, err := db.DB()
	require.NoError(t, err)

	sqlDB.SetMaxOpenConns(20)
	sqlDB.SetMaxIdleConns(10)

	require.NoError(t, db.AutoMigrate(
		&model.User{},
		&model.UserSession{},
	))

	t.Cleanup(func() {
		require.NoError(t, sqlDB.Close())
	})

	return db
}

func createTestUser(t *testing.T, db *gorm.DB) *model.User {
	t.Helper()

	id := uuid.NewString()

	user := &model.User{
		Nickname:     "test_" + id[:12],
		Email:        "test_" + id + "@example.com",
		Password:     "test-password-hash",
		TokenVersion: 1,
	}

	require.NoError(t, db.Create(user).Error)

	return user
}

func createTestSessions(
	t *testing.T,
	db *gorm.DB,
	userID uint,
	count int,
) {
	t.Helper()

	now := time.Now()

	sessions := make([]model.UserSession, 0, count)

	for i := 0; i < count; i++ {
		sessions = append(sessions, model.UserSession{
			SessionID:    uuid.NewString(),
			UserID:       userID,
			DeviceName:   fmt.Sprintf("Test Device %d", i),
			UserAgent:    "Go Test",
			IPAddress:    "127.0.0.1",
			LastActiveAt: now,
			ExpiresAt:    now.Add(24 * time.Hour),
		})
	}

	require.NoError(t, db.Create(&sessions).Error)
}

func TestRevokeAllAndIncrementTokenVersion_Concurrent(t *testing.T) {
	db := setupTestDB(t)

	user := createTestUser(t, db)

	repo := NewUserSessionRepository(db)

	createTestSessions(t, db, user.ID, 5)

	const workers = 10

	var wg sync.WaitGroup

	start := make(chan struct{})
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			_, err := repo.RevokeAllAndIncrementTokenVersion(
				context.Background(),
				user.ID,
				time.Now(),
			)

			errs <- err
		}()
	}

	close(start)

	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}

	// 验证 TokenVersion
	var updatedUser model.User

	require.NoError(t, db.First(&updatedUser, user.ID).Error)

	require.Equal(
		t,
		user.TokenVersion+workers,
		updatedUser.TokenVersion,
	)

	// 验证全部 Session 已撤销
	var activeCount int64

	require.NoError(t,
		db.Model(&model.UserSession{}).
			Where(
				"user_id = ? AND revoked_at IS NULL",
				user.ID,
			).
			Count(&activeCount).Error,
	)

	require.Zero(t, activeCount)
}
