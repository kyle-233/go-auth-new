package database

import (
	"fmt"
	"time"

	"github.com/kyle-233/go-auth-new/config"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func NewPostgres(cfg *config.Config) (*gorm.DB, error) {
	dsn := fmt.Sprintf(
		"host=%s user=%s dbname=%s port=%s sslmode=%s TimeZone=Asia/Shanghai",
		cfg.PostgresHost,
		cfg.PostgresUser,
		// cfg.PostgresPassword,
		cfg.PostgresDB,
		cfg.PostgresPort,
		cfg.PostgresSSLMode,
	)

	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{
		TranslateError: true,
	})

	if err != nil {
		return nil, err
	}

	// 获取底层 database/sql 连接池
	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}

	// 最大空闲连接数
	sqlDB.SetMaxIdleConns(10)

	// 最大打开连接数
	sqlDB.SetMaxOpenConns(100)

	// 连接最大生命周期
	sqlDB.SetConnMaxLifetime(time.Hour)

	// 检查数据库连接
	if err := sqlDB.Ping(); err != nil {
		return nil, err
	}

	return db, nil
}
