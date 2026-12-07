// Package c2web implementa o adaptador de apresentação HTTP para a interface web
// administrativa do SOC no Plano de Controle (C2).
//
// Camada DDD: Infrastructure (adaptador de entrada HTTP estático). Não importa
// nem altera internal/domain ou internal/application: apenas entrega a SPA
// embutida no binário e compõe o roteamento preservando 100% das rotas da API
// existente em internal/infrastructure/c2api.
package c2web

import (
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

const (
	// ContentSecurityPolicy restritiva: proíbe scripts/estilos inline e origens externas,
	// reduzindo drasticamente a superfície de XSS ao exibir URLs/snippets de alertas.
	ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)

// Em Go, a diretiva //go:embed instrui o compilador a empacotar todos os arquivos
// estáticos dentro do próprio binário em tempo de compilação (tipo embed.FS).
// Isso preserva compilação pura (CGO_ENABLED=0), imagem Docker distroless e
// execução offline/air-gapped sem depender de arquivos soltos em disco.
//
//go:embed static
var staticFiles embed.FS

// NewHandler cria o http.Handler responsável por servir a interface web do SOC
// a partir do sistema de arquivos embutido em memória, aplicando cabeçalhos de
// segurança obrigatórios em todas as respostas.
func NewHandler() (http.Handler, error) {
	// fs.Sub remove o prefixo "static/" da árvore embutida para que "static/index.html"
	// seja acessado simplesmente como "index.html".
	sub, err := fs.Sub(staticFiles, "static")
	if err != nil {
		return nil, fmt.Errorf("open embedded web static fs: %w", err)
	}

	indexBytes, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		return nil, fmt.Errorf("read embedded index.html: %w", err)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applySecurityHeaders(w.Header())

		// Apenas GET e HEAD são aceitos para recursos estáticos da interface web.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// path.Clean (pacote path POSIX, nunca filepath) normaliza "/" e bloqueia
		// tentativas de path traversal como "/../go.mod" antes de consultar o embed.FS.
		cleanPath := path.Clean("/" + r.URL.Path)

		if cleanPath == "/" || cleanPath == "/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(indexBytes)
			}
			return
		}

		if strings.HasPrefix(cleanPath, "/assets/") {
			relPath := strings.TrimPrefix(cleanPath, "/")
			info, statErr := fs.Stat(sub, relPath)
			if statErr != nil || info.IsDir() {
				http.NotFound(w, r)
				return
			}

			data, readErr := fs.ReadFile(sub, relPath)
			if readErr != nil {
				http.NotFound(w, r)
				return
			}

			w.Header().Set("Content-Type", contentTypeForAsset(relPath, data))
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(data)
			}
			return
		}

		http.NotFound(w, r)
	}), nil
}

// NewCompositeHandler compõe a API REST existente (apiHandler) com a interface web
// (webHandler) em um único listener HTTP.
//
// Em Go, http.Handler é uma interface simples (ServeHTTP) que permite compor
// middlewares e roteadores sem acoplamento: todas as rotas /healthz e /api/*
// têm precedência absoluta e vão para apiHandler (jamais retornam HTML de UI).
func NewCompositeHandler(apiHandler, webHandler http.Handler) http.Handler {
	if webHandler == nil {
		return apiHandler
	}
	if apiHandler == nil {
		return webHandler
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "/healthz" || p == "/api" || strings.HasPrefix(p, "/api/") {
			apiHandler.ServeHTTP(w, r)
			return
		}
		webHandler.ServeHTTP(w, r)
	})
}

func applySecurityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", ContentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
}

func contentTypeForAsset(relPath string, data []byte) string {
	switch path.Ext(relPath) {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json":
		return "application/json; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	default:
		return http.DetectContentType(data)
	}
}
