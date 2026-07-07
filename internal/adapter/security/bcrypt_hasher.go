package security

import "golang.org/x/crypto/bcrypt"

// custo 12 é um meio-termo razoável entre segurança e latência de login;
// custos maiores viram gargalo perceptível sob carga sem hardware dedicado.
const bcryptCost = 12

type BcryptHasher struct{}

func NewBcryptHasher() *BcryptHasher {
	return &BcryptHasher{}
}

func (BcryptHasher) Hash(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func (BcryptHasher) Verify(password, hash string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}
