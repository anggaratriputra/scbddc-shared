package jwt

import (
	"os"
	"time"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"github.com/golang-jwt/jwt/v5"
)

var (
	jwtAccessSecret  = []byte(os.Getenv("JWT_SECRET"))         // Secret for access token
	jwtRefreshSecret = []byte(os.Getenv("JWT_REFRESH_SECRET")) // Secret for refresh token
)

func GenerateAccessToken(accountID primitive.ObjectID, username string) (string, error) {
	claims := jwt.MapClaims{
		"account_id": accountID.Hex(),
		"username":   username,
		"exp":        time.Now().Add(24 * time.Hour).Unix(),
		"iat":        time.Now().Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(jwtAccessSecret)
}

func GenerateRefreshToken(accountID primitive.ObjectID, tokenID string, duration time.Duration) (string, error) {
	claims := jwt.MapClaims{
		"account_id": accountID.Hex(),
		"token_id":   tokenID,
		"exp":        time.Now().Add(duration).Unix(),
		"iat":        time.Now().Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(jwtRefreshSecret)
}


// ✅ Verifies access token from cookie
func VerifyAccessToken(tokenStr string) (jwt.MapClaims, error) {
	token, err := jwt.Parse(tokenStr, func(t *jwt.Token) (interface{}, error) {
		return jwtAccessSecret, nil
	})

	if err != nil || !token.Valid {
		return nil, err
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, err
	}

	return claims, nil
}

// ✅ Verifies refresh token from cookie or header
func VerifyRefreshToken(tokenStr string) (jwt.MapClaims, error) {
	token, err := jwt.Parse(tokenStr, func(t *jwt.Token) (interface{}, error) {
		return jwtRefreshSecret, nil
	})

	if err != nil || !token.Valid {
		return nil, err
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, err
	}

	return claims, nil
}
