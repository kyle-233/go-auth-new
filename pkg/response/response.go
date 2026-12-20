package response

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

/**
错误码	含义
0	成功
40001	请求参数错误
40101	未登录或 Token 无效
40301	没有操作权限
40401	用户不存在
40901	用户名已存在
40902	邮箱已存在
50001	服务器内部错误
*/

type Response struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data"`
}

// 成功响应
func Success(c *gin.Context, data any) {
	c.JSON(http.StatusOK, Response{
		Code:    0,
		Message: "success",
		Data:    data,
	})
}

// 自定义成功响应消息
func SuccessWithMessage(c *gin.Context, message string, data any) {
	c.JSON(http.StatusOK, Response{
		Code:    0,
		Message: message,
		Data:    data,
	})
}

// 失败响应
func Fail(c *gin.Context, httpStatus int, code int, message string) {
	c.JSON(httpStatus, Response{
		Code:    code,
		Message: message,
		Data:    nil,
	})
}
