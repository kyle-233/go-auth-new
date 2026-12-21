package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kyle-233/go-auth-new/internal/model"
	"github.com/kyle-233/go-auth-new/pkg/response"
)

// AdminMiddleware 管理员权限校验
func AdminMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// 1. 获取当前用户角色
		roleValue, exists := c.Get(ContextUserRoleKey)
		if !exists {
			response.Fail(
				c,
				http.StatusUnauthorized,
				40101,
				"unauthorized",
			)
			c.Abort()
			return
		}

		// 2. 验证角色类型
		role, ok := roleValue.(string)
		if !ok {
			response.Fail(
				c,
				http.StatusForbidden,
				40301,
				"invalid user role",
			)
			c.Abort()
			return
		}

		// 3. 判断是否为管理员
		if role != model.UserRoleAdmin {
			response.Fail(
				c,
				http.StatusForbidden,
				40301,
				"admin permission required",
			)
			c.Abort()
			return
		}

		c.Next()
	}
}
