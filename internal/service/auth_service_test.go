package service

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"dev/renanbambam/goauth/internal/domain"
)

type fakeUserRepo struct {
	mu     sync.Mutex
	byID   map[string]domain.User
	byMail map[string]domain.User
}

func newFakeUserRepo() *fakeUserRepo {
	return &fakeUserRepo{
		byID:   make(map[string]domain.User),
		byMail: make(map[string]domain.User),
	}
}

func (r *fakeUserRepo) Save(_ context.Context, user domain.User) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byID[user.ID] = user
	r.byMail[user.Email] = user
	return nil
}

func (r *fakeUserRepo) FindByEmail(_ context.Context, email string) (*domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.byMail[email]
	if !ok {
		return nil, nil
	}
	return &u, nil
}

func (r *fakeUserRepo) FindByID(_ context.Context, id string) (*domain.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.byID[id]
	if !ok {
		return nil, domain.ErrUserNotFound
	}
	return &u, nil
}

type fakeTokenStore struct {
	mu      sync.Mutex
	revoked map[string]bool
}

func newFakeTokenStore() *fakeTokenStore {
	return &fakeTokenStore{revoked: make(map[string]bool)}
}

func (s *fakeTokenStore) Revoke(_ context.Context, tokenID string, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[tokenID] = true
	return nil
}

func (s *fakeTokenStore) IsRevoked(_ context.Context, tokenID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked[tokenID], nil
}

// fakeHasher evita custo de bcrypt nos testes — só precisa satisfazer o contrato.
type fakeHasher struct{}

func (fakeHasher) Hash(password string) (string, error) {
	return "hashed:" + password, nil
}

func (fakeHasher) Verify(password, hash string) bool {
	return "hashed:"+password == hash
}

func newTestService() *AuthService {
	return NewAuthService(newFakeUserRepo(), newFakeTokenStore(), fakeHasher{}, "test-secret")
}

func TestRegister_Success(t *testing.T) {
	svc := newTestService()

	user, err := svc.Register(context.Background(), "user@example.com", "securepass123")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if user.Email != "user@example.com" {
		t.Errorf("expected email to match, got %q", user.Email)
	}
	if user.ID == "" {
		t.Error("expected generated ID, got empty string")
	}
}

func TestRegister_InvalidEmail(t *testing.T) {
	svc := newTestService()

	_, err := svc.Register(context.Background(), "not-an-email", "securepass123")
	if !errors.Is(err, domain.ErrInvalidEmail) {
		t.Fatalf("expected ErrInvalidEmail, got %v", err)
	}
}

func TestRegister_WeakPassword(t *testing.T) {
	svc := newTestService()

	_, err := svc.Register(context.Background(), "user@example.com", "short")
	if !errors.Is(err, domain.ErrWeakPassword) {
		t.Fatalf("expected ErrWeakPassword, got %v", err)
	}
}

func TestRegister_DuplicateEmail(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	if _, err := svc.Register(ctx, "user@example.com", "securepass123"); err != nil {
		t.Fatalf("unexpected error on first register: %v", err)
	}

	_, err := svc.Register(ctx, "user@example.com", "anotherpass123")
	if !errors.Is(err, domain.ErrEmailAlreadyExists) {
		t.Fatalf("expected ErrEmailAlreadyExists, got %v", err)
	}
}

func TestLogin_Success(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	if _, err := svc.Register(ctx, "user@example.com", "securepass123"); err != nil {
		t.Fatalf("unexpected error on register: %v", err)
	}

	access, refresh, err := svc.Login(ctx, "user@example.com", "securepass123")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if access == "" || refresh == "" {
		t.Fatal("expected non-empty access and refresh tokens")
	}
}

func TestLogin_WrongPassword(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	if _, err := svc.Register(ctx, "user@example.com", "securepass123"); err != nil {
		t.Fatalf("unexpected error on register: %v", err)
	}

	_, _, err := svc.Login(ctx, "user@example.com", "wrongpass")
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
}

func TestLogin_UnknownUser(t *testing.T) {
	svc := newTestService()

	_, _, err := svc.Login(context.Background(), "ghost@example.com", "whatever123")
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
}

func TestValidateToken_ValidAccessToken(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	svc.Register(ctx, "user@example.com", "securepass123")
	access, _, err := svc.Login(ctx, "user@example.com", "securepass123")
	if err != nil {
		t.Fatalf("unexpected error on login: %v", err)
	}

	claims, err := svc.ValidateToken(ctx, access)
	if err != nil {
		t.Fatalf("unexpected error validating token: %v", err)
	}
	if claims.Kind != domain.TokenKindAccess {
		t.Errorf("expected access token kind, got %v", claims.Kind)
	}
}

func TestRevoke_TokenBecomesInvalid(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	svc.Register(ctx, "user@example.com", "securepass123")
	access, _, err := svc.Login(ctx, "user@example.com", "securepass123")
	if err != nil {
		t.Fatalf("unexpected error on login: %v", err)
	}

	if err := svc.Revoke(ctx, access); err != nil {
		t.Fatalf("unexpected error revoking token: %v", err)
	}

	_, err = svc.ValidateToken(ctx, access)
	if !errors.Is(err, domain.ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked, got %v", err)
	}
}

func TestRefresh_RotatesRefreshToken(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	svc.Register(ctx, "user@example.com", "securepass123")
	_, refresh, err := svc.Login(ctx, "user@example.com", "securepass123")
	if err != nil {
		t.Fatalf("unexpected error on login: %v", err)
	}

	newAccess, newRefresh, err := svc.Refresh(ctx, refresh)
	if err != nil {
		t.Fatalf("unexpected error on refresh: %v", err)
	}
	if newAccess == "" || newRefresh == "" {
		t.Fatal("expected non-empty tokens from refresh")
	}

	// o refresh token antigo já foi rotacionado — usá-lo de novo deve falhar
	if _, _, err := svc.Refresh(ctx, refresh); !errors.Is(err, domain.ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked reusing old refresh token, got %v", err)
	}
}

func TestRefresh_RejectsAccessToken(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	svc.Register(ctx, "user@example.com", "securepass123")
	access, _, err := svc.Login(ctx, "user@example.com", "securepass123")
	if err != nil {
		t.Fatalf("unexpected error on login: %v", err)
	}

	if _, _, err := svc.Refresh(ctx, access); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken passing an access token to refresh, got %v", err)
	}
}
