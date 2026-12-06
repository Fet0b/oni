//go:build windows

package identity

import (
	"os"
	"os/user"
)

// SystemResolver resolve usuário e hostname no Windows.
// Na Fase 1 usa o usuário do processo atual; na Fase 4 (Windows Service SYSTEM)
// será evoluído para consultar a sessão interativa ativa via wtsapi32.dll (DOMÍNIO\usuário).
type SystemResolver struct{}

// NewSystemResolver cria o resolvedor de identidade no Windows.
func NewSystemResolver() SystemResolver {
	return SystemResolver{}
}

// CurrentUser retorna o usuário da conta em execução no Windows com fallback SYSTEM.
func (SystemResolver) CurrentUser() string {
	u, err := user.Current()
	if err != nil || u.Username == "" {
		return "SYSTEM"
	}
	return u.Username
}

// Hostname retorna o nome da estação Windows.
func (SystemResolver) Hostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown-host"
	}
	return h
}
