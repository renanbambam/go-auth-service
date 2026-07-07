package port

import (
	"context"
	"time"
)

// TokenStore mantém a blacklist de tokens revogados. A implementação usa
// Redis com TTL igual ao tempo restante do token, então não precisa de
// limpeza manual — a entrada expira sozinha.
type TokenStore interface {
	Revoke(ctx context.Context, tokenID string, ttl time.Duration) error
	IsRevoked(ctx context.Context, tokenID string) (bool, error)
}
