package utils

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

func GeneratePasswordResetToken() (string, string, error) {
	// 生成 32 字节随机数
	b := make([]byte, 32)

	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}

	// 转换成 URL 安全的 Token
	token := base64.RawURLEncoding.EncodeToString(b)

	// 数据库只保存 Hash
	tokenHash := HashPasswordResetToken(token)

	return token, tokenHash, nil
}

func HashPasswordResetToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}
