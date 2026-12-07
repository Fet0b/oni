//go:build !windows

package windivert

import (
	"context"
	"errors"
	"log/slog"
)

// ErrUnsupportedPlatform indica que a interceptação transparente via WinDivert
// requer estação Windows (mantendo compilação e testes verdes no Linux/macOS).
var ErrUnsupportedPlatform = errors.New("transparent windivert redirector is only supported on Windows")

// Config agrupa parâmetros e dependências do redirecionador transparente.
type Config struct {
	HTTPProxyPort  uint16
	HTTPSProxyPort uint16
	NAT            *NATTable
	Logger         *slog.Logger
}

// Redirector é o stub seguro multiplataforma para ambientes não-Windows.
type Redirector struct{}

// NewRedirector retorna ErrUnsupportedPlatform fora do Windows.
func NewRedirector(_ Config) (*Redirector, error) {
	return nil, ErrUnsupportedPlatform
}

// Start satisfaz o contrato do redirecionador fora do Windows.
func (r *Redirector) Start(_ context.Context) error {
	return ErrUnsupportedPlatform
}

// Close encerra o stub sem erro.
func (r *Redirector) Close() error {
	return nil
}
