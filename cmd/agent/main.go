// Package main é a camada de interface/bootstrap (cmd/agent) responsável por
// carregar configurações, realizar injeção de dependências entre as camadas DDD
// e gerenciar o ciclo de vida gracioso do processo.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Fet0b/anjo/internal/application"
	"github.com/Fet0b/anjo/internal/domain"
	"github.com/Fet0b/anjo/internal/infrastructure/cache"
	"github.com/Fet0b/anjo/internal/infrastructure/identity"
	"github.com/Fet0b/anjo/internal/infrastructure/proxy"
	"github.com/Fet0b/anjo/internal/infrastructure/storage"
)

// slogAlertDispatcher implementa domain.AlertDispatcher na Fase 1 usando um
// buffered channel não-bloqueante para registrar alertas mascarados em background.
type slogAlertDispatcher struct {
	ch     chan domain.SecurityAlert
	logger *slog.Logger
}

func newSlogAlertDispatcher(bufferSize int, logger *slog.Logger) *slogAlertDispatcher {
	return &slogAlertDispatcher{
		ch:     make(chan domain.SecurityAlert, bufferSize),
		logger: logger,
	}
}

// Enqueue tenta enviar ao canal sem bloquear o Data Plane (select com default).
func (d *slogAlertDispatcher) Enqueue(alert domain.SecurityAlert) bool {
	select {
	case d.ch <- alert:
		return true
	default:
		d.logger.Warn("alert queue full; dropping event to protect data plane", "rule_ids", alert.RuleIDs)
		return false
	}
}

func (d *slogAlertDispatcher) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			// Drena alertas remanescentes no buffer antes de encerrar.
			for {
				select {
				case alert := <-d.ch:
					d.logAlert(alert)
				default:
					return
				}
			}
		case alert := <-d.ch:
			d.logAlert(alert)
		}
	}
}

func (d *slogAlertDispatcher) logAlert(alert domain.SecurityAlert) {
	d.logger.Warn("dlp_alert",
		"alert_id", alert.ID,
		"action", alert.Action,
		"username", alert.Username,
		"hostname", alert.Hostname,
		"url", alert.URL,
		"rule_ids", alert.RuleIDs,
		"masked_snippet", alert.MaskedSnippet,
		"policy_version", alert.PolicyVersion,
	)
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:8080", "Endereço de escuta do proxy explícito")
	policyPath := flag.String("policy", "configs/policy.example.json", "Caminho para o arquivo JSON da política local")
	caCertPath := flag.String("ca-cert", "certs/ca.crt", "Caminho para o certificado da Root CA (PEM)")
	caKeyPath := flag.String("ca-key", "certs/ca.key", "Caminho para a chave privada da Root CA (PEM)")
	maxBodyBytes := flag.Int64("max-body-bytes", proxy.DefaultMaxInspectBytes, "Limite máximo de inspeção de corpo (bytes)")
	genCA := flag.Bool("gen-ca", false, "Gera Root CA de desenvolvimento se os arquivos não existirem")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	policy, err := storage.LoadPolicyFromFile(*policyPath)
	if err != nil {
		logger.Error("failed loading policy", "path", *policyPath, "err", err)
		os.Exit(1)
	}

	if *genCA {
		if _, err := os.Stat(*caCertPath); errors.Is(err, os.ErrNotExist) {
			certPEM, keyPEM, genErr := proxy.GenerateSelfSignedCA("Anjo Corporate Root CA (Dev)")
			if genErr != nil {
				logger.Error("failed generating dev CA", "err", genErr)
				os.Exit(1)
			}
			if writeErr := proxy.WriteCAFiles(*caCertPath, *caKeyPath, certPEM, keyPEM); writeErr != nil {
				logger.Error("failed writing dev CA files", "err", writeErr)
				os.Exit(1)
			}
			logger.Info("generated development Root CA", "cert", *caCertPath, "key", *caKeyPath)
		}
	}

	ca, err := proxy.LoadCertAuthority(*caCertPath, *caKeyPath)
	if err != nil {
		logger.Error("failed loading Root CA (use --gen-ca for dev or provide valid PEM files)", "err", err)
		os.Exit(1)
	}

	// Injeção de dependências respeitando DDD: infrastructure -> application -> domain.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	policyRepo := cache.NewMemoryPolicyRepository(policy)
	dispatcher := newSlogAlertDispatcher(256, logger)
	go dispatcher.Run(ctx)

	idResolver := identity.NewSystemResolver()
	inspectUC := application.NewInspectRequestUseCase(policyRepo, dispatcher, idResolver)

	proxyHandler, err := proxy.NewServer(proxy.Config{
		CA:              ca,
		Policies:        policyRepo,
		Inspector:       inspectUC,
		MaxInspectBytes: *maxBodyBytes,
		Logger:          logger,
	})
	if err != nil {
		logger.Error("failed initializing proxy server", "err", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           proxyHandler,
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		logger.Info("anjo-agent listening (explicit MITM proxy)", "addr", *listenAddr, "policy_version", policy.Version)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("proxy server stopped unexpectedly", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down gracefully...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
