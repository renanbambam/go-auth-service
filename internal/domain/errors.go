package domain

import "errors"

var (
	ErrInvalidCredentials = errors.New("credenciais inválidas")
	ErrEmailAlreadyExists = errors.New("email já cadastrado")
	ErrInvalidToken       = errors.New("token inválido")
	ErrTokenRevoked       = errors.New("token revogado")
	ErrUserNotFound       = errors.New("usuário não encontrado")
	ErrInvalidEmail       = errors.New("email inválido")
	ErrWeakPassword       = errors.New("senha muito curta")
)
