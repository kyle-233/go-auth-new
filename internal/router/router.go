package router

import (
	"github.com/gin-gonic/gin"
	"github.com/kyle-233/go-auth-new/config"
	"github.com/kyle-233/go-auth-new/internal/handler"
	"github.com/kyle-233/go-auth-new/internal/middleware"
	"github.com/kyle-233/go-auth-new/internal/repository"
	"github.com/kyle-233/go-auth-new/internal/service"
	"github.com/kyle-233/go-auth-new/pkg/redis"

	goredis "github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

func Setup(
	r *gin.Engine,
	db *gorm.DB,
	redisClient *goredis.Client,
	cfg *config.Config,
) *service.LoginAuditService {
	// 初始化 Repository
	userRepo := repository.NewUserRepository(db)
	emailVerificationRepo := repository.NewEmailVerificationRepository(db)
	passwordResetRepo := repository.NewPasswordResetRepository(db)
	sessionRepo := repository.NewUserSessionRepository(db)
	loginAuditRepo := repository.NewLoginAuditRepository(db)

	// 初始化 Redis Store
	refreshTokenStore := redis.NewRefreshTokenStore(redisClient)
	emailRateLimitStore := redis.NewEmailRateLimitStore(redisClient)
	passwordResetRateLimitStore := redis.NewPasswordResetRateLimitStore(redisClient)

	loginRateLimitStore := redis.NewLoginRateLimitStore(redisClient)

	loginRateLimitService := service.NewLoginRateLimitService(
		loginRateLimitStore,
		cfg,
	)

	if err := loginRateLimitService.Validate(); err != nil {
		panic(err)
	}

	loginAuditService := service.NewLoginAuditService(loginAuditRepo)

	// 初始化 Service
	sessionService := service.NewSessionService(
		sessionRepo,
		refreshTokenStore,
		cfg,
	)
	userService := service.NewUserService(userRepo, refreshTokenStore)
	emailService := service.NewEmailService(cfg)
	emailVerificationService := service.NewEmailVerificationService(
		emailVerificationRepo,
		userRepo,
		emailService,
		emailRateLimitStore,
		sessionService,
		cfg,
	)
	authService := service.NewAuthService(
		userRepo,
		cfg,
		refreshTokenStore,
		emailVerificationService,
		sessionService,
		loginRateLimitService,
		loginAuditService,
	)
	passwordResetService := service.NewPasswordResetService(
		passwordResetRepo,
		userRepo,
		emailService,
		passwordResetRateLimitStore,
		refreshTokenStore,
		cfg,
	)

	// 初始化 Handler
	userHandler := handler.NewUserHandler(userService)
	authHandler := handler.NewAuthHandler(authService, cfg)
	emailVerificationHandler := handler.NewEmailVerificationHandler(
		emailVerificationService,
	)
	passwordResetHandler := handler.NewPasswordResetHandler(
		passwordResetService,
	)
	sessionHandler := handler.NewSessionHandler(sessionService)
	loginAuditHandler := handler.NewLoginAuditHandler(loginAuditService)
	adminLoginAuditHandler := handler.NewAdminLoginAuditHandler(
		loginAuditService,
	)

	adminUserHandler := handler.NewAdminUserHandler(userService)
	emailChangeHandler := handler.NewEmailChangeHandler(
		emailVerificationService,
	)

	// 注册路由
	api := r.Group("/api/v1")
	{
		// 用户模块
		users := api.Group("/users")
		{
			users.GET("", userHandler.GetUserList)
			users.GET("/:id", userHandler.GetUserByID)
		}
		// 认证模块
		auth := api.Group("/auth")
		{
			auth.POST("/register", authHandler.Register)
			auth.POST("/login", authHandler.Login)
			auth.POST("/refresh", authHandler.Refresh)
			auth.POST("/logout", authHandler.Logout)

			// 邮箱模块
			email := auth.Group("/email")
			{
				email.POST("/verify", emailVerificationHandler.VerifyEmail)
				email.POST("/resend", emailVerificationHandler.ResendVerificationEmail)
			}

			// 密码模块
			password := auth.Group("/password")
			{
				password.POST("/forgot", passwordResetHandler.RequestPasswordReset)
				password.POST("/reset", passwordResetHandler.ResetPassword)
			}
		}

		// 需要登录认证的路由
		protected := api.Group("")
		protected.Use(
			middleware.AuthMiddleware(
				cfg,
				userRepo,
				sessionRepo,
			),
		)
		{
			// 后续需要登录才能访问的接口

			protected.GET("/users/me", userHandler.GetMe)
			// 更新当前用户资料
			protected.PATCH("/users/me", userHandler.UpdateMe)

			protected.PATCH("/users/me/password", userHandler.ChangePassword)

			protected.POST("/auth/logout-all", authHandler.LogoutAll)

			// Session 管理
			protected.GET("/sessions", sessionHandler.GetSessions)
			protected.DELETE("/sessions/:sessionID", sessionHandler.RevokeSession)

			protected.GET(
				"/login-audits",
				loginAuditHandler.GetMyLoginAudits,
			)

			// 邮箱更换
			protected.POST(
				"/users/me/email/change",
				emailChangeHandler.SendVerification,
			)

			protected.POST(
				"/users/me/email/confirm",
				emailChangeHandler.Confirm,
			)
		}

		adminGroup := api.Group("/admin")
		adminGroup.Use(
			middleware.AuthMiddleware(
				cfg,
				userRepo,
				sessionRepo,
			),
		)
		adminGroup.Use(middleware.AdminMiddleware())

		adminGroup.GET(
			"/login-audits",
			adminLoginAuditHandler.GetLoginAudits,
		)

		adminGroup.GET("/users", adminUserHandler.GetUsers)

		adminGroup.PATCH(
			"/users/:id/role",
			adminUserHandler.UpdateUserRole,
		)
	}

	return loginAuditService
}
