package config

import (
	"os"
	"strconv"
	"time"

	"github.com/joho/godotenv"
)

type Config struct {
	AppPort string

	PostgresHost     string
	PostgresPort     string
	PostgresUser     string
	PostgresPassword string
	PostgresDB       string
	PostgresSSLMode  string

	RedisAddr     string
	RedisPassword string
	RedisDB       int

	JWTAccessSecret  string
	JWTRefreshSecret string

	JWTAccessExpire  time.Duration
	JWTRefreshExpire time.Duration

	CookieSecure bool

	SMTPHost     string
	SMTPPort     string
	SMTPUsername string
	SMTPPassword string
	SMTPFrom     string

	EmailVerificationURL    string
	EmailVerificationExpire time.Duration

	PasswordResetURL    string
	PasswordResetExpire time.Duration

	// Login Rate Limit
	LoginMaxFailures   int
	LoginFailureWindow time.Duration
	LoginLockDuration  time.Duration
	LoginIPMaxAttempts int
	LoginIPWindow      time.Duration

	LoginMaxLockDuration time.Duration
	LoginLockLevelTTL    time.Duration

	LoginAuditRetention time.Duration
}

func LoadConfig() (*Config, error) {
	// 1. 加载环境变量
	if err := LoadEnv(); err != nil {
		return nil, err
	}

	redisDB, err := strconv.Atoi(getEnv("REDIS_DB", "0"))
	if err != nil {
		return nil, err
	}

	accessExpire, err := time.ParseDuration(
		getEnv("JWT_ACCESS_EXPIRE", "15m"),
	)
	if err != nil {
		return nil, err
	}

	refreshExpire, err := time.ParseDuration(
		getEnv("JWT_REFRESH_EXPIRE", "168h"),
	)
	if err != nil {
		return nil, err
	}

	cfg := &Config{
		AppPort: getEnv("APP_PORT", "8080"),

		PostgresHost:     getEnv("POSTGRES_HOST", "127.0.0.1"),
		PostgresPort:     getEnv("POSTGRES_PORT", "5432"),
		PostgresUser:     getEnv("POSTGRES_USER", "lubingfu"),
		PostgresPassword: getEnv("POSTGRES_PASSWORD", ""),
		PostgresDB:       getEnv("POSTGRES_DB", "go_auth"),
		PostgresSSLMode:  getEnv("POSTGRES_SSLMODE", "disable"),

		RedisAddr:     getEnv("REDIS_ADDR", "127.0.0.1:6379"),
		RedisPassword: getEnv("REDIS_PASSWORD", ""),
		RedisDB:       redisDB,

		JWTAccessSecret:  getEnv("JWT_ACCESS_SECRET", ""),
		JWTRefreshSecret: getEnv("JWT_REFRESH_SECRET", ""),

		JWTAccessExpire:  accessExpire,
		JWTRefreshExpire: refreshExpire,

		CookieSecure: getEnv("COOKIE_SECURE", "false") == "true",

		SMTPHost:     getEnv("SMTP_HOST", ""),
		SMTPPort:     getEnv("SMTP_PORT", "587"),
		SMTPUsername: getEnv("SMTP_USERNAME", ""),
		SMTPPassword: getEnv("SMTP_PASSWORD", ""),
		SMTPFrom:     getEnv("SMTP_FROM", ""),

		PasswordResetURL: getEnv(
			"PASSWORD_RESET_URL",
			"http://localhost:3000/reset-password",
		),

		PasswordResetExpire: getDurationEnv(
			"PASSWORD_RESET_EXPIRE",
			15*time.Minute,
		),

		EmailVerificationURL: getEnv(
			"EMAIL_VERIFICATION_URL",
			"http://localhost:3000/verify-email",
		),
		EmailVerificationExpire: getDurationEnv(
			"EMAIL_VERIFICATION_EXPIRE",
			15*time.Minute,
		),

		// Login Rate Limit
		LoginMaxFailures: getIntEnv(
			"LOGIN_MAX_FAILURES",
			5,
		),

		LoginFailureWindow: getDurationEnv(
			"LOGIN_FAILURE_WINDOW",
			15*time.Minute,
		),

		LoginLockDuration: getDurationEnv(
			"LOGIN_LOCK_DURATION",
			15*time.Minute,
		),

		LoginIPMaxAttempts: getIntEnv(
			"LOGIN_IP_MAX_ATTEMPTS",
			20,
		),

		LoginIPWindow: getDurationEnv(
			"LOGIN_IP_WINDOW",
			time.Minute,
		),

		LoginMaxLockDuration: getDurationEnv(
			"LOGIN_MAX_LOCK_DURATION",
			60*time.Minute,
		),
		LoginLockLevelTTL: getDurationEnv(
			"LOGIN_LOCK_LEVEL_TTL",
			30*24*time.Hour,
		),
		LoginAuditRetention: getDurationEnv("LOGIN_AUDIT_RETENTION", 180*24*time.Hour),
	}

	// log.Printf("Config: %+v", cfg)

	return cfg, nil
}

func LoadEnv() error {
	env := os.Getenv("APP_ENV")

	if env == "" {
		env = "development"
	}

	envFile := ".env." + env

	// 文件不存在时，允许使用系统环境变量
	if err := godotenv.Load(envFile); err != nil {
		if _, statErr := os.Stat(envFile); os.IsNotExist(statErr) {
			return nil
		}
		return err
	}

	return nil
}

func getEnv(key, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	return value
}

func getDurationEnv(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)

	if value == "" {
		return fallback
	}

	duration, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}

	return duration
}

func getIntEnv(key string, fallback int) int {
	value := os.Getenv(key)

	if value == "" {
		return fallback
	}

	result, err := strconv.Atoi(value)
	if err != nil || result <= 0 {
		return fallback
	}

	return result
}
