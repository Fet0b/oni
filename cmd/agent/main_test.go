package main

import (
	"os"
	"path/filepath"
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
		w, closeFn, err := openLogWriter("   ")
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

		w1, close1, err := openLogWriter(logPath)
		if err != nil {
			t.Fatalf("first openLogWriter error: %v", err)
		}
		if _, err := w1.Write([]byte("line1\n")); err != nil {
			t.Fatalf("write line1 error: %v", err)
		}
		if err := close1(); err != nil {
			t.Fatalf("close1 error: %v", err)
		}

		w2, close2, err := openLogWriter(logPath)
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
