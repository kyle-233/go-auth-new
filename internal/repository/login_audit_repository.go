package repository

import (
	"context"
	"errors"
	"time"

	"github.com/kyle-233/go-auth-new/internal/model"
	"gorm.io/gorm"
)

type LoginAuditRepository struct {
	db *gorm.DB
}

type LoginAuditFilter struct {
	Event     string
	IPAddress string
	EmailHash string
	StartTime *time.Time
	EndTime   *time.Time
}

func NewLoginAuditRepository(db *gorm.DB) *LoginAuditRepository {
	return &LoginAuditRepository{
		db: db,
	}
}

// Create 创建登录审计日志。
func (r *LoginAuditRepository) Create(
	ctx context.Context,
	record *model.LoginAuditLog,
) error {
	if record == nil {
		return errors.New("login audit log is nil")
	}

	return r.db.WithContext(ctx).Create(record).Error
}

// FindByUserID 查询用户登录审计记录。
func (r *LoginAuditRepository) FindByUserID(
	ctx context.Context,
	userID uint,
	page int,
	pageSize int,
) ([]model.LoginAuditLog, int64, error) {
	if userID == 0 {
		return nil, 0, errors.New("invalid user ID")
	}

	if page < 1 {
		page = 1
	}

	if pageSize < 1 {
		pageSize = 20
	}

	if pageSize > 100 {
		pageSize = 100
	}

	query := r.db.WithContext(ctx).
		Model(&model.LoginAuditLog{}).
		Where("user_id = ?", userID)

	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize

	var logs []model.LoginAuditLog

	err := query.
		Order("created_at DESC").
		Order("id DESC").
		Offset(offset).
		Limit(pageSize).
		Find(&logs).Error

	if err != nil {
		return nil, 0, err
	}

	return logs, total, nil
}

// FindByEmailHash 根据邮箱 Hash 查询登录审计记录。
func (r *LoginAuditRepository) FindByEmailHash(
	emailHash string,
	page int,
	pageSize int,
) ([]model.LoginAuditLog, int64, error) {
	if emailHash == "" {
		return nil, 0, errors.New("email hash is empty")
	}

	if page < 1 {
		page = 1
	}

	if pageSize < 1 {
		pageSize = 20
	}

	if pageSize > 100 {
		pageSize = 100
	}

	query := r.db.Model(&model.LoginAuditLog{}).
		Where("email_hash = ?", emailHash)

	var total int64

	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	var logs []model.LoginAuditLog

	offset := (page - 1) * pageSize

	err := query.
		Order("created_at DESC").
		Order("id DESC").
		Offset(offset).
		Limit(pageSize).
		Find(&logs).Error

	if err != nil {
		return nil, 0, err
	}

	return logs, total, nil
}

// DeleteExpired 删除指定时间之前的审计日志。
// 用于后续定期清理过期数据。
func (r *LoginAuditRepository) DeleteExpired(
	ctx context.Context,
	before time.Time,
) (int64, error) {
	result := r.db.WithContext(ctx).
		Where("created_at < ?", before).
		Delete(&model.LoginAuditLog{})

	return result.RowsAffected, result.Error
}

// FindAll 管理员查询全部登录审计记录
func (r *LoginAuditRepository) FindAll(
	ctx context.Context,
	filter LoginAuditFilter,
	page int,
	pageSize int,
) ([]model.LoginAuditLog, int64, error) {
	if page < 1 {
		page = 1
	}

	if pageSize < 1 {
		pageSize = 20
	}

	if pageSize > 100 {
		pageSize = 100
	}

	query := r.db.WithContext(ctx).
		Model(&model.LoginAuditLog{})

	if filter.Event != "" {
		query = query.Where("event = ?", filter.Event)
	}

	if filter.IPAddress != "" {
		query = query.Where("ip_address = ?", filter.IPAddress)
	}

	if filter.EmailHash != "" {
		query = query.Where("email_hash = ?", filter.EmailHash)
	}

	if filter.StartTime != nil {
		query = query.Where("created_at >= ?", *filter.StartTime)
	}

	if filter.EndTime != nil {
		query = query.Where("created_at <= ?", *filter.EndTime)
	}

	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize

	var logs []model.LoginAuditLog

	err := query.
		Order("created_at DESC").
		Order("id DESC").
		Offset(offset).
		Limit(pageSize).
		Find(&logs).Error

	if err != nil {
		return nil, 0, err
	}

	return logs, total, nil
}
