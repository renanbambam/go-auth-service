package domain

import "time"

type TokenKind string

const (
	TokenKindAccess  TokenKind = "access"
	TokenKindRefresh TokenKind = "refresh"
)

// Claims é a representação interna de um token decodificado — mantém o
// domínio livre de acoplamento à biblioteca JWT usada pela camada de serviço.
type Claims struct {
	UserID    string
	Kind      TokenKind
	TokenID   string
	ExpiresAt time.Time
	IssuedAt  time.Time
}
