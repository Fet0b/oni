package winsvc

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"runtime"
	"testing"
)

func TestRunValidatesNilFunc(t *testing.T) {
	err := Run(DefaultServiceName, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err == nil {
		t.Fatal("expected error when run function is nil")
	}
}

func TestRunExecutesAndPropagatesResult(t *testing.T) {
	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("nil return", func(t *testing.T) {
		called := false
		err := Run("", discardLogger, func(ctx context.Context, ready func()) error {
			if ctx == nil {
				t.Fatal("expected non-nil context")
			}
			if ready == nil {
				t.Fatal("expected non-nil ready callback")
			}
			ready()
			called = true
			return nil
		})
		if err != nil {
			t.Fatalf("Run returned unexpected error: %v", err)
		}
		if !called {
			t.Fatal("expected run function to be called")
		}
	})

	t.Run("error return", func(t *testing.T) {
		wantErr := errors.New("boom")
		err := Run(DefaultServiceName, nil, func(_ context.Context, ready func()) error {
			if ready == nil {
				t.Fatal("expected non-nil ready callback")
			}
			return wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("Run error = %v, want %v", err, wantErr)
		}
	})
}

func TestIsWindowsServiceNonWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("non-Windows assertion only")
	}
	isSvc, err := IsWindowsService()
	if err != nil {
		t.Fatalf("IsWindowsService error: %v", err)
	}
	if isSvc {
		t.Fatal("expected IsWindowsService() == false on non-Windows")
	}
}
