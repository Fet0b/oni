package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestParseListenPort(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		want    uint16
		wantErr bool
	}{
		{name: "valid ipv4 port", addr: "0.0.0.0:18080", want: 18080},
		{name: "valid loopback port", addr: "127.0.0.1:443", want: 443},
		{name: "zero port rejected", addr: "127.0.0.1:0", wantErr: true},
		{name: "missing port rejected", addr: "127.0.0.1", wantErr: true},
		{name: "non-numeric port rejected", addr: "127.0.0.1:http", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseListenPort(tc.addr)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got port %d", tc.addr, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.addr, err)
			}
			if got != tc.want {
				t.Fatalf("parseListenPort(%q) = %d, want %d", tc.addr, got, tc.want)
			}
		})
	}
}

func TestOpenLogWriter(t *testing.T) {
	t.Run("empty path returns stdout", func(t *testing.T) {
		w, closeFn, err := openLogWriter("   ", defaultLogMaxBytes, defaultLogMaxBackups)
		if err != nil {
			t.Fatalf("openLogWriter empty error: %v", err)
		}
		if w != os.Stdout {
			t.Fatalf("expected os.Stdout when log file path is empty")
		}
		if err := closeFn(); err != nil {
			t.Fatalf("closeFn error: %v", err)
		}
	})

	t.Run("creates parent directory and appends to log file", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "nested", "logs", "oni-agent.log")

		w1, close1, err := openLogWriter(logPath, defaultLogMaxBytes, defaultLogMaxBackups)
		if err != nil {
			t.Fatalf("first openLogWriter error: %v", err)
		}
		if _, err := w1.Write([]byte("line1\n")); err != nil {
			t.Fatalf("write line1 error: %v", err)
		}
		if err := close1(); err != nil {
			t.Fatalf("close1 error: %v", err)
		}

		w2, close2, err := openLogWriter(logPath, defaultLogMaxBytes, defaultLogMaxBackups)
		if err != nil {
			t.Fatalf("second openLogWriter error: %v", err)
		}
		if _, err := w2.Write([]byte("line2\n")); err != nil {
			t.Fatalf("write line2 error: %v", err)
		}
		if err := close2(); err != nil {
			t.Fatalf("close2 error: %v", err)
		}

		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("ReadFile error: %v", err)
		}
		if string(raw) != "line1\nline2\n" {
			t.Fatalf("log content = %q, want %q", string(raw), "line1\nline2\n")
		}
	})
}

func TestRotatingLogWriterRotatesAndCapsBackups(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "oni-agent.log")
	const maxBytes = 64
	const maxBackups = 3

	w, closeFn, err := openLogWriter(logPath, maxBytes, maxBackups)
	if err != nil {
		t.Fatalf("openLogWriter error: %v", err)
	}
	defer func() {
		_ = closeFn()
	}()

	// Escreve 8 entradas de 40 bytes cada (cada par dispara rotação antes de passar de 64 bytes).
	for i := 0; i < 8; i++ {
		line := fmt.Sprintf("entry-%02d: 0123456789abcdef0123456789abc\n", i)
		if _, err := w.Write([]byte(line)); err != nil {
			t.Fatalf("Write(%d) error: %v", i, err)
		}
	}

	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("Stat active log error: %v", err)
	}
	if info.Size() > maxBytes {
		t.Fatalf("active log size = %d, want <= %d", info.Size(), maxBytes)
	}

	for i := 1; i <= maxBackups; i++ {
		backup := fmt.Sprintf("%s.%d", logPath, i)
		if _, err := os.Stat(backup); err != nil {
			t.Fatalf("expected backup %s to exist: %v", backup, err)
		}
	}
	overflow := fmt.Sprintf("%s.%d", logPath, maxBackups+1)
	if _, err := os.Stat(overflow); !os.IsNotExist(err) {
		t.Fatalf("expected overflow backup %s not to exist (err=%v)", overflow, err)
	}
}

func TestRotatingLogWriterConcurrentRace(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "concurrent.log")
	w, closeFn, err := openLogWriter(logPath, 128, 3)
	if err != nil {
		t.Fatalf("openLogWriter error: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				msg := fmt.Sprintf("worker=%02d iter=%02d level=INFO msg=heartbeat\n", id, i)
				if _, writeErr := w.Write([]byte(msg)); writeErr != nil {
					t.Errorf("concurrent Write error: %v", writeErr)
				}
			}
		}(g)
	}
	wg.Wait()

	if err := closeFn(); err != nil {
		t.Fatalf("closeFn error: %v", err)
	}

	overflow := fmt.Sprintf("%s.4", logPath)
	if _, err := os.Stat(overflow); !os.IsNotExist(err) {
		t.Fatalf("expected at most 3 rotated backups, found %s", overflow)
	}
}
