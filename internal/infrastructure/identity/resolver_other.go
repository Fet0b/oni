//go:build !windows

// Package identity resolve o usuário ativo e o hostname da estação satisfazendo
// domain.IdentityResolver de forma multiplataforma.
package identity

import (
	"os"
	"os/user"
)

// SystemResolver resolve identidade em ambientes Linux/macOS (desenvolvimento/testes).
type SystemResolver struct{}

// NewSystemResolver cria um resolvedor de identidade para sistemas não-Windows.
func NewSystemResolver() SystemResolver {
	return SystemResolver{}
}

// CurrentUser retorna o usuário atual do processo (fallback "unknown" se indisponível).
func (SystemResolver) CurrentUser() string {
	u, err := user.Current()
	if err != nil || u.Username == "" {
		return "unknown"
	}
	return u.Username
}

// Hostname retorna o nome da máquina local.
func (SystemResolver) Hostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown-host"
	}
	return h
}
