//go:build windows

package winsvc

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"
)

const stopShutdownTimeout = 15 * time.Second

func isWindowsServicePlatform() (bool, error) {
	return svc.IsWindowsService()
}

func runPlatform(serviceName string, logger *slog.Logger, run RunFunc) error {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("winsvc: detect windows service mode: %w", err)
	}
	if !isSvc {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return run(ctx, func() {})
	}

	logger.Info("starting Windows service lifecycle", "service", serviceName)
	return svc.Run(serviceName, &agentService{
		name:   serviceName,
		logger: logger,
		run:    run,
	})
}

// agentService implementa svc.Handler (Execute) para traduzir comandos do SCM
// (Stop, Shutdown, Interrogate) em cancelamento de context.Context.
type agentService struct {
	name   string
	logger *slog.Logger
	run    RunFunc
}

func (h *agentService) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const acceptedCmds = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan struct{})
	var readyOnce sync.Once
	markReady := func() {
		readyOnce.Do(func() { close(readyCh) })
	}

	// Buffer 1 impede bloqueio da goroutine caso o SCM saia antes do retorno por timeout.
	errCh := make(chan error, 1)
	go func() {
		errCh <- h.run(ctx, markReady)
	}()

	// Aguarda sinal explícito de prontidão (listeners vinculados e WinDivert preparado)
	// antes de reportar svc.Running ao SCM, evitando falso positivo de Start-Service.
waitReady:
	for {
		select {
		case <-readyCh:
			break waitReady

		case err := <-errCh:
			changes <- svc.Status{State: svc.StopPending}
			if err != nil {
				h.logger.Error("windows service failed during startup", "service", h.name, "err", err)
				return false, 1
			}
			return false, 0

		case c, ok := <-r:
			if !ok {
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				h.waitShutdown(errCh)
				return false, 0
			}
			switch c.Cmd {
			case svc.Interrogate:
				changes <- svc.Status{State: svc.StartPending}
			case svc.Stop, svc.Shutdown:
				h.logger.Info("received Windows SCM stop/shutdown during startup; aborting cleanly", "service", h.name, "cmd", c.Cmd)
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				h.waitShutdown(errCh)
				return false, 0
			default:
				h.logger.Warn("ignoring unsupported SCM control request during startup", "service", h.name, "cmd", c.Cmd)
			}
		}
	}

	changes <- svc.Status{State: svc.Running, Accepts: acceptedCmds}

	for {
		select {
		case err := <-errCh:
			changes <- svc.Status{State: svc.StopPending}
			if err != nil {
				h.logger.Error("windows service runtime failed", "service", h.name, "err", err)
				return false, 1
			}
			return false, 0

		case c, ok := <-r:
			if !ok {
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				h.waitShutdown(errCh)
				return false, 0
			}

			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				h.logger.Info("received Windows SCM stop/shutdown request; initiating fail-open shutdown", "service", h.name, "cmd", c.Cmd)
				changes <- svc.Status{State: svc.StopPending}
				// Cancela o ctx para fechar handles WinDivert (Fail-Open) e drenar servidores HTTP.
				cancel()
				h.waitShutdown(errCh)
				return false, 0
			default:
				h.logger.Warn("ignoring unsupported SCM control request", "service", h.name, "cmd", c.Cmd)
			}
		}
	}
}

func (h *agentService) waitShutdown(errCh <-chan error) {
	timer := time.NewTimer(stopShutdownTimeout)
	defer timer.Stop()

	select {
	case err := <-errCh:
		if err != nil {
			h.logger.Warn("agent returned error during service shutdown", "service", h.name, "err", err)
		}
	case <-timer.C:
		h.logger.Warn("timed out waiting for graceful agent shutdown; exiting service handler", "service", h.name, "timeout", stopShutdownTimeout)
	}
}
