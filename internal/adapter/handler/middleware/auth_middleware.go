package middleware

import (
	"context"
	"net/http"
	"strings"

	"dev/renanbambam/goauth/internal/service"
)

type contextKey string

const userIDContextKey contextKey = "userID"

// Auth extrai o Bearer token, valida contra o AuthService (assinatura,
// expiração e blacklist) e injeta o user ID no contexto da requisição.
func Auth(auth *service.AuthService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			header := r.Header.Get("Authorization")
			token, ok := strings.CutPrefix(header, "Bearer ")
			if !ok || token == "" {
				http.Error(w, "token ausente", http.StatusUnauthorized)
				return
			}

			claims, err := auth.ValidateToken(r.Context(), token)
			if err != nil {
				http.Error(w, "token inválido", http.StatusUnauthorized)
				return
			}

			ctx := context.WithValue(r.Context(), userIDContextKey, claims.UserID)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func UserIDFromContext(ctx context.Context) (string, bool) {
	userID, ok := ctx.Value(userIDContextKey).(string)
	return userID, ok
}
