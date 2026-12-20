package utils

import (
	"crypto/rand"
	"encoding/hex"
)

func GenerateNickname() (string, error) {
	bytes := make([]byte, 4)

	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}

	return "user_" + hex.EncodeToString(bytes), nil
}
