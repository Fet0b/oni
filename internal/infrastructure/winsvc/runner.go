// Package winsvc encapsula o ciclo de vida do agente como Serviço do Windows
// (Service Control Manager - SCM) ou em modo interativo de terminal.
package winsvc

import (
	"context"
	"errors"
	"log/slog"
	"strings"
)

// DefaultServiceName é o nome padrão do serviço Windows registrado pelo instalador.
const DefaultServiceName = "OniDLPAgent"

// RunFunc representa a função principal de execução do agente controlada por context.Context.
// O callback ready deve ser chamado assim que armazenamento, Root CA e listeners locais
// estiverem vinculados e prontos para atender (no modo Windows Service, isso sinaliza
// svc.Running ao SCM; pode ser chamado múltiplas vezes com segurança). Quando ctx for
// cancelado (SIGINT/SIGTERM ou Stop/Shutdown do SCM), RunFunc deve acionar o Fail-Open e
// encerrar graciosamente.
type RunFunc func(ctx context.Context, ready func()) error

// IsWindowsService informa se o processo atual está rodando sob o Service Control Manager (SCM).
func IsWindowsService() (bool, error) {
	return isWindowsServicePlatform()
}

// Run executa run integrado ao SCM do Windows quando iniciado como serviço,
// ou em modo interativo controlado por sinais do SO caso contrário.
func Run(serviceName string, logger *slog.Logger, run RunFunc) error {
	if run == nil {
		return errors.New("winsvc: run function cannot be nil")
	}
	if strings.TrimSpace(serviceName) == "" {
		serviceName = DefaultServiceName
	}
	if logger == nil {
		logger = slog.Default()
	}
	return runPlatform(serviceName, logger, run)
}
