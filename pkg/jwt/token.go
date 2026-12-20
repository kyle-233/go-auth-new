package jwt

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
)

const (
	TokenTypeAccess  = "access"
	TokenTypeRefresh = "refresh"
)

type Claims struct {
	TokenType    string `json:"token_type"`
	TokenVersion int    `json:"token_version"`
	SessionID    string `json:"session_id"`

	jwtv5.RegisteredClaims
}

// 生成随机 JTI
func generateJTI() (string, error) {
	b := make([]byte, 16)

	if _, err := rand.Read(b); err != nil {
		return "", err
	}

	return hex.EncodeToString(b), nil
}

func GenerateTokenWithVersion(
	secret string,
	userID uint,
	tokenType string,
	tokenVersion int,
	sessionID string,
	expire time.Duration,
) (string, string, error) {

	if secret == "" {
		return "", "", errors.New("jwt secret is empty")
	}

	if userID == 0 {
		return "", "", errors.New("invalid user ID")
	}

	if tokenType != TokenTypeAccess &&
		tokenType != TokenTypeRefresh {
		return "", "", errors.New("invalid token type")
	}

	if tokenVersion < 1 {
		return "", "", errors.New("invalid token version")
	}

	if sessionID == "" {
		return "", "", errors.New("session ID is empty")
	}

	if expire <= 0 {
		return "", "", errors.New("invalid token expiration")
	}

	jti, err := generateJTI()
	if err != nil {
		return "", "", err
	}

	now := time.Now()

	claims := Claims{
		TokenType:    tokenType,
		TokenVersion: tokenVersion,
		SessionID:    sessionID,
		RegisteredClaims: jwtv5.RegisteredClaims{
			Subject:   strconv.FormatUint(uint64(userID), 10),
			ID:        jti,
			IssuedAt:  jwtv5.NewNumericDate(now),
			ExpiresAt: jwtv5.NewNumericDate(now.Add(expire)),
		},
	}

	token := jwtv5.NewWithClaims(
		jwtv5.SigningMethodHS256,
		claims,
	)

	tokenString, err := token.SignedString([]byte(secret))
	if err != nil {
		return "", "", err
	}

	return tokenString, jti, nil
}

// 验证 Token
func ParseToken(
	secret string,
	tokenString string,
	expectedType string,
) (*Claims, error) {

	if secret == "" {
		return nil, errors.New("jwt secret is empty")
	}

	claims := &Claims{}

	token, err := jwtv5.ParseWithClaims(
		tokenString,
		claims,
		func(token *jwtv5.Token) (any, error) {
			if token.Method != jwtv5.SigningMethodHS256 {
				return nil, errors.New("unexpected signing method")
			}

			return []byte(secret), nil
		},
		jwtv5.WithValidMethods([]string{"HS256"}),
		jwtv5.WithExpirationRequired(),
		jwtv5.WithIssuedAt(),
	)

	if err != nil {
		return nil, err
	}

	if !token.Valid {
		return nil, errors.New("invalid token")
	}

	if claims.IssuedAt == nil {
		return nil, errors.New("missing issued at")
	}

	if claims.ExpiresAt == nil {
		return nil, errors.New("missing expiration")
	}

	if claims.TokenType != expectedType {
		return nil, errors.New("invalid token type")
	}

	if claims.Subject == "" || claims.ID == "" {
		return nil, errors.New("invalid token claims")
	}

	if claims.TokenVersion < 1 {
		return nil, errors.New("invalid token version")
	}

	if claims.SessionID == "" {
		return nil, errors.New("missing session ID")
	}

	return claims, nil
}
