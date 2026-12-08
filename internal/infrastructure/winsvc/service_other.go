//go:build !windows

package winsvc

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

func isWindowsServicePlatform() (bool, error) {
	return false, nil
}

func runPlatform(_ string, _ *slog.Logger, run RunFunc) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, func() {})
}
