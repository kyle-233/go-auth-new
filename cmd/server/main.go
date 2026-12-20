package main

import (
	"context"
	"database/sql"
	"log"
	"net/http"
	"time"

	"github.com/kyle-233/go-auth-new/internal/model"
	"github.com/kyle-233/go-auth-new/internal/router"
	redisClient "github.com/kyle-233/go-auth-new/pkg/redis"

	"github.com/gin-gonic/gin"
	"github.com/kyle-233/go-auth-new/config"
	"github.com/kyle-233/go-auth-new/pkg/database"
)

func main() {
	// 1. 加载配置
	cfg, err := config.LoadConfig()
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}

	// 2. 连接 PostgreSQL
	db, err := database.NewPostgres(cfg)
	if err != nil {
		log.Fatalf("连接 PostgreSQL 失败: %v", err)
	}

	sqlDB, err := db.DB()
	if err != nil {
		log.Fatalf("获取数据库连接失败: %v", err)
	}
	defer sqlDB.Close()

	// 3. 连接 Redis
	rdb, err := redisClient.NewRedis(cfg)
	if err != nil {
		log.Fatalf("连接 Redis 失败: %v", err)
	}
	defer rdb.Close()

	// 创建或更新 users 表
	if err := db.AutoMigrate(
		&model.User{},
		&model.EmailVerification{},
		&model.PasswordReset{},
		&model.UserSession{},
	); err != nil {
		log.Fatalf("用户表迁移失败: %v", err)
	}

	// 4. 创建 Gin
	r := gin.Default()

	router.Setup(r, db, rdb, cfg)

	// 5. 健康检查
	r.GET("/health", func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(
			c.Request.Context(),
			3*time.Second,
		)
		defer cancel()

		dbErr := sqlDB.PingContext(ctx)
		redisErr := rdb.Ping(ctx).Err()

		if dbErr != nil || redisErr != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"status": "error",
				"postgres": map[string]string{
					"status": statusOf(dbErr),
				},
				"redis": map[string]string{
					"status": statusOf(redisErr),
				},
			})
			return
		}

		c.JSON(http.StatusOK, gin.H{
			"status":   "ok",
			"postgres": "connected",
			"redis":    "connected",
		})
	})

	// 测试接口
	r.GET("ping", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"message": "pong",
		})
	})

	// 6. 启动服务
	if err := r.Run(":" + cfg.AppPort); err != nil {
		log.Fatalf("启动服务失败: %v", err)
	}
}

func statusOf(err error) string {
	if err != nil {
		return "disconnected"
	}
	return "connected"
}

// 确保 sql 包在这里不需要额外导入时可以删除
var _ *sql.DB
