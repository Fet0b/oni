package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

const (
	// defaultLogMaxBytes define o limite padrão de 10 MB por arquivo de log do serviço (FR-020).
	defaultLogMaxBytes int64 = 10 * 1024 * 1024
	// defaultLogMaxBackups mantém até 3 arquivos históricos rotacionados (.1, .2, .3).
	defaultLogMaxBackups = 3
)

// rotatingLogWriter implementa io.WriteCloser thread-safe com rotação automática
// por tamanho máximo, garantindo que logs do Serviço Windows não esgotem o disco.
type rotatingLogWriter struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int
	file       *os.File
	size       int64
}

func newRotatingLogWriter(path string, maxBytes int64, maxBackups int) (*rotatingLogWriter, error) {
	if maxBytes <= 0 {
		maxBytes = defaultLogMaxBytes
	}
	if maxBackups < 0 {
		maxBackups = defaultLogMaxBackups
	}

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create log directory: %w", err)
		}
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat log file: %w", err)
	}

	return &rotatingLogWriter{
		path:       path,
		maxBytes:   maxBytes,
		maxBackups: maxBackups,
		file:       f,
		size:       info.Size(),
	}, nil
}

// Write grava p no arquivo ativo sob sync.Mutex e rotaciona antes de ultrapassar maxBytes.
func (w *rotatingLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.file == nil {
		return 0, os.ErrClosed
	}

	if w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}

	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingLogWriter) rotateLocked() error {
	if w.file != nil {
		if err := w.file.Close(); err != nil {
			w.file = nil
			return fmt.Errorf("close log file before rotation: %w", err)
		}
		w.file = nil
	}

	if w.maxBackups == 0 {
		f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		w.file = f
		w.size = 0
		return nil
	}

	oldest := fmt.Sprintf("%s.%d", w.path, w.maxBackups)
	_ = os.Remove(oldest)

	for i := w.maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", w.path, i)
		dst := fmt.Sprintf("%s.%d", w.path, i+1)
		if _, err := os.Stat(src); err == nil {
			// No Windows os.Rename falha se o destino existir; removemos antes.
			_ = os.Remove(dst)
			if err := os.Rename(src, dst); err != nil {
				return fmt.Errorf("rotate log backup %s -> %s: %w", src, dst, err)
			}
		}
	}

	firstBackup := fmt.Sprintf("%s.1", w.path)
	if _, err := os.Stat(w.path); err == nil {
		_ = os.Remove(firstBackup)
		if err := os.Rename(w.path, firstBackup); err != nil {
			return fmt.Errorf("rotate active log %s -> %s: %w", w.path, firstBackup, err)
		}
	}

	// O_TRUNC após rotação assegura arquivo ativo novo e zerado mesmo se houver corrida externa.
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("reopen rotated log file: %w", err)
	}
	w.file = f
	w.size = 0
	return nil
}

// Close fecha o descritor do arquivo de log ativo com segurança.
func (w *rotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
