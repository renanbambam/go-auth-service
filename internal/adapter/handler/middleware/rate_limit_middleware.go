package middleware

import (
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/redis/go-redis/v9"
)

// RateLimit limita requisições por IP usando um contador no Redis. O contador
// expira sozinho no fim da janela — não precisa de job de limpeza.
// Só funciona corretamente com uma instância do app; múltiplas instâncias
// atrás de um load balancer precisariam de uma janela deslizante distribuída.
func RateLimit(client *redis.Client, limit int, window time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := clientIP(r)
			key := fmt.Sprintf("ratelimit:%s", ip)

			ctx := r.Context()
			count, err := client.Incr(ctx, key).Result()
			if err != nil {
				// Redis fora do ar não deve derrubar o serviço inteiro.
				next.ServeHTTP(w, r)
				return
			}
			if count == 1 {
				client.Expire(ctx, key, window)
			}

			if count > int64(limit) {
				http.Error(w, "muitas requisições, tente novamente mais tarde", http.StatusTooManyRequests)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func clientIP(r *http.Request) string {
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		return forwarded
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
