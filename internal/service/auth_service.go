package service

import (
	"context"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"dev/renanbambam/goauth/internal/domain"
	"dev/renanbambam/goauth/internal/domain/port"
)

const minPasswordLength = 8

type claims struct {
	UserID string           `json:"sub"`
	Kind   domain.TokenKind `json:"kind"`
	jwt.RegisteredClaims
}

type AuthService struct {
	users      port.UserRepository
	tokens     port.TokenStore
	hasher     port.PasswordHasher
	jwtSecret  []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
}

func NewAuthService(users port.UserRepository, tokens port.TokenStore, hasher port.PasswordHasher, jwtSecret string) *AuthService {
	return &AuthService{
		users:      users,
		tokens:     tokens,
		hasher:     hasher,
		jwtSecret:  []byte(jwtSecret),
		accessTTL:  15 * time.Minute,
		refreshTTL: 7 * 24 * time.Hour,
	}
}

func (s *AuthService) Register(ctx context.Context, email, password string) (*domain.User, error) {
	user := domain.User{Email: email}
	if !user.IsEmailValid() {
		return nil, domain.ErrInvalidEmail
	}
	if len(password) < minPasswordLength {
		return nil, domain.ErrWeakPassword
	}

	existing, _ := s.users.FindByEmail(ctx, email)
	if existing != nil {
		return nil, domain.ErrEmailAlreadyExists
	}

	hash, err := s.hasher.Hash(password)
	if err != nil {
		return nil, err
	}

	user = domain.User{
		ID:           uuid.New().String(),
		Email:        email,
		PasswordHash: hash,
		CreatedAt:    time.Now(),
	}

	if err := s.users.Save(ctx, user); err != nil {
		return nil, err
	}
	return &user, nil
}

func (s *AuthService) Login(ctx context.Context, email, password string) (access, refresh string, err error) {
	user, err := s.users.FindByEmail(ctx, email)
	if err != nil || user == nil {
		return "", "", domain.ErrInvalidCredentials
	}

	if !s.hasher.Verify(password, user.PasswordHash) {
		return "", "", domain.ErrInvalidCredentials
	}

	access, err = s.generateToken(user.ID, s.accessTTL, domain.TokenKindAccess)
	if err != nil {
		return "", "", err
	}

	refresh, err = s.generateToken(user.ID, s.refreshTTL, domain.TokenKindRefresh)
	if err != nil {
		return "", "", err
	}

	return access, refresh, nil
}

// Refresh troca um refresh token válido por um novo par de tokens. O refresh
// usado é revogado imediatamente (rotação) — se alguém interceptar um refresh
// token antigo, ele já não serve pra nada na próxima tentativa de uso.
func (s *AuthService) Refresh(ctx context.Context, refreshToken string) (access, refresh string, err error) {
	parsed, err := s.parseAndValidate(ctx, refreshToken)
	if err != nil {
		return "", "", err
	}
	if parsed.Kind != domain.TokenKindRefresh {
		return "", "", domain.ErrInvalidToken
	}

	if err := s.revokeByClaims(ctx, parsed); err != nil {
		return "", "", err
	}

	access, err = s.generateToken(parsed.UserID, s.accessTTL, domain.TokenKindAccess)
	if err != nil {
		return "", "", err
	}

	refresh, err = s.generateToken(parsed.UserID, s.refreshTTL, domain.TokenKindRefresh)
	if err != nil {
		return "", "", err
	}

	return access, refresh, nil
}

// Revoke adiciona o token informado na blacklist, qualquer que seja seu tipo.
func (s *AuthService) Revoke(ctx context.Context, tokenString string) error {
	parsed, err := s.parseAndValidate(ctx, tokenString)
	if err != nil {
		return err
	}
	return s.revokeByClaims(ctx, parsed)
}

// ValidateToken é usado pelo middleware de autenticação — retorna os claims
// se o token for válido, não expirado e não revogado.
func (s *AuthService) ValidateToken(ctx context.Context, tokenString string) (*domain.Claims, error) {
	return s.parseAndValidate(ctx, tokenString)
}

func (s *AuthService) revokeByClaims(ctx context.Context, c *domain.Claims) error {
	ttl := time.Until(c.ExpiresAt)
	if ttl <= 0 {
		return nil // já expirou, não precisa ocupar espaço na blacklist
	}
	return s.tokens.Revoke(ctx, c.TokenID, ttl)
}

func (s *AuthService) generateToken(userID string, ttl time.Duration, kind domain.TokenKind) (string, error) {
	now := time.Now()
	c := claims{
		UserID: userID,
		Kind:   kind,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.New().String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
	return token.SignedString(s.jwtSecret)
}

func (s *AuthService) parseAndValidate(ctx context.Context, tokenString string) (*domain.Claims, error) {
	parsed := &claims{}
	_, err := jwt.ParseWithClaims(tokenString, parsed, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, domain.ErrInvalidToken
		}
		return s.jwtSecret, nil
	})
	if err != nil {
		return nil, domain.ErrInvalidToken
	}

	revoked, err := s.tokens.IsRevoked(ctx, parsed.ID)
	if err != nil {
		return nil, err
	}
	if revoked {
		return nil, domain.ErrTokenRevoked
	}

	return &domain.Claims{
		UserID:    parsed.UserID,
		Kind:      parsed.Kind,
		TokenID:   parsed.ID,
		ExpiresAt: parsed.ExpiresAt.Time,
		IssuedAt:  parsed.IssuedAt.Time,
	}, nil
}
