//go:build !windows

package identity

import (
	"os"
	"os/user"
)

// SystemResolver resolve identidade em ambientes Linux/macOS (desenvolvimento/testes).
// Por implementar CurrentUser() e Hostname(), satisfaz implicitamente domain.IdentityResolver.
type SystemResolver struct{}

// NewSystemResolver cria um resolvedor de identidade para sistemas não-Windows.
func NewSystemResolver() *SystemResolver {
	return &SystemResolver{}
}

// CurrentUser retorna o usuário atual do processo (fallback "unknown" se indisponível).
func (*SystemResolver) CurrentUser() string {
	u, err := user.Current()
	if err != nil || u.Username == "" {
		return "unknown"
	}
	return u.Username
}

// Hostname retorna o nome da máquina local.
func (*SystemResolver) Hostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown-host"
	}
	return h
}
