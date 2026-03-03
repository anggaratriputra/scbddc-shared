package middleware

import (
	"fmt"
	"github.com/gofiber/fiber/v2"
	"github.com/anggaratriputra/scbddc-shared/jwt"
)

func JWTMiddleware() fiber.Handler {
	return func(c *fiber.Ctx) error {
		token := c.Cookies("access_token")
		if token == "" {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "Missing token"})
		}

		claims, err := jwt.VerifyAccessToken(token)
		if err != nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "Invalid token"})
		}

		// ⛑️ Safe string casting
		accountID := fmt.Sprintf("%v", claims["account_id"])
		if accountID == "" || accountID == "000000000000000000000000" {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "Unauthorized"})
		}

		c.Locals("account_id", accountID)

		if username, ok := claims["username"]; ok {
			c.Locals("username", fmt.Sprintf("%v", username))
		}

		return c.Next()
	}
}
