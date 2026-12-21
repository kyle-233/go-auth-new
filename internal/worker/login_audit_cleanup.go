package worker

import (
	"context"
	"log"
	"time"

	"github.com/kyle-233/go-auth-new/internal/service"
)

type LoginAuditCleanupWorker struct {
	auditService *service.LoginAuditService
	retention    time.Duration
	interval     time.Duration
}

func NewLoginAuditCleanupWorker(
	auditService *service.LoginAuditService,
	retention time.Duration,
	interval time.Duration,
) *LoginAuditCleanupWorker {
	return &LoginAuditCleanupWorker{
		auditService: auditService,
		retention:    retention,
		interval:     interval,
	}
}

func (w *LoginAuditCleanupWorker) Start(ctx context.Context) {
	if w.retention <= 0 || w.interval <= 0 {
		log.Println("login audit cleanup disabled: invalid configuration")
		return
	}

	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	// 启动时先执行一次
	w.cleanup(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.cleanup(ctx)
		}
	}
}

func (w *LoginAuditCleanupWorker) cleanup(ctx context.Context) {
	count, err := w.auditService.DeleteExpired(ctx, w.retention)
	if err != nil {
		log.Printf("login audit cleanup failed: %v", err)
		return
	}

	if count > 0 {
		log.Printf("login audit cleanup completed: deleted %d records", count)
	}
}
