package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kyle-233/go-auth-new/config"
	"github.com/kyle-233/go-auth-new/internal/model"
	"github.com/kyle-233/go-auth-new/internal/router"
	"github.com/kyle-233/go-auth-new/internal/worker"
	"github.com/kyle-233/go-auth-new/pkg/database"
	redisClient "github.com/kyle-233/go-auth-new/pkg/redis"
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

	// 4. 数据库迁移
	if err := db.AutoMigrate(
		&model.User{},
		&model.EmailVerification{},
		&model.PasswordReset{},
		&model.UserSession{},
		&model.LoginAuditLog{},
	); err != nil {
		log.Fatalf("数据库迁移失败: %v", err)
	}

	// 5. 创建 Gin
	r := gin.Default()

	// Router 初始化并返回 LoginAuditService
	loginAuditService := router.Setup(r, db, rdb, cfg)

	// 6. 健康检查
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

	r.GET("/ping", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"message": "pong",
		})
	})

	// 7. 应用生命周期 Context
	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	// 8. 启动登录审计日志清理 Worker
	cleanupWorker := worker.NewLoginAuditCleanupWorker(
		loginAuditService,
		cfg.LoginAuditRetention,
		24*time.Hour,
	)

	go cleanupWorker.Start(ctx)

	// 9. 启动 HTTP Server
	server := &http.Server{
		Addr:    ":" + cfg.AppPort,
		Handler: r,
	}

	serverErr := make(chan error, 1)

	go func() {
		log.Printf("HTTP server listening on :%s", cfg.AppPort)
		serverErr <- server.ListenAndServe()
	}()

	select {
	case err := <-serverErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("HTTP 服务启动失败: %v", err)
		}

	case <-ctx.Done():
		log.Println("收到关闭信号，准备关闭服务...")

		shutdownCtx, cancel := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cancel()

		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("HTTP 服务优雅关闭失败: %v", err)
		}
	}

	// 通知 Worker 退出
	stop()
	log.Println("服务已关闭")
}

func statusOf(err error) string {
	if err != nil {
		return "disconnected"
	}
	return "connected"
}
