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
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Fet0b/anjo/internal/application"
	"github.com/Fet0b/anjo/internal/domain"
	"github.com/Fet0b/anjo/internal/infrastructure/cache"
	"github.com/Fet0b/anjo/internal/infrastructure/identity"
	"github.com/Fet0b/anjo/internal/infrastructure/proxy"
	"github.com/Fet0b/anjo/internal/infrastructure/storage"
	"github.com/Fet0b/anjo/internal/infrastructure/telemetry"
)

// slogAlertDispatcher implementa domain.AlertDispatcher no modo standalone (sem C2)
// usando um buffered channel não-bloqueante para registrar alertas mascarados em background.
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
	policyPath := flag.String("policy", "configs/policy.example.json", "Caminho para o arquivo JSON da política local (bootstrap/fallback)")
	caCertPath := flag.String("ca-cert", "certs/ca.crt", "Caminho para o certificado da Root CA (PEM)")
	caKeyPath := flag.String("ca-key", "certs/ca.key", "Caminho para a chave privada da Root CA (PEM)")
	maxBodyBytes := flag.Int64("max-body-bytes", proxy.DefaultMaxInspectBytes, "Limite máximo de inspeção de corpo (bytes)")
	genCA := flag.Bool("gen-ca", false, "Gera Root CA de desenvolvimento se os arquivos não existirem")

	stateDBPath := flag.String("state-db", "", "Caminho do banco embarcado bbolt (fila offline + cache de política)")
	c2URL := flag.String("c2-url", os.Getenv("ANJO_C2_URL"), "URL base do servidor C2 (ex.: http://127.0.0.1:9090)")
	c2Token := flag.String("c2-token", os.Getenv("C2_AGENT_TOKEN"), "Bearer token do agente para autenticar no C2")
	syncInterval := flag.Duration("sync-interval", 60*time.Second, "Intervalo de sincronização condicional de política com o C2")
	maxPendingAlerts := flag.Int("max-pending-alerts", storage.DefaultMaxPendingAlerts, "Teto de alertas retidos offline no bbolt")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	c2Enabled := strings.TrimSpace(*c2URL) != ""
	resolvedStateDB := strings.TrimSpace(*stateDBPath)
	if c2Enabled && resolvedStateDB == "" {
		resolvedStateDB = "data/agent-state.db"
	}

	var bboltStore *storage.BBoltStore
	if resolvedStateDB != "" {
		var err error
		bboltStore, err = storage.OpenBBoltStore(resolvedStateDB, *maxPendingAlerts)
		if err != nil {
			logger.Error("failed opening bbolt state db", "path", resolvedStateDB, "err", err)
			os.Exit(1)
		}
		defer func() {
			if closeErr := bboltStore.Close(); closeErr != nil {
				logger.Warn("failed closing bbolt state db", "err", closeErr)
			}
		}()
	}

	// Ordem de boot resiliente a ambiente offline: bbolt (policy_cache) -> fallback JSON local.
	var initialPolicy *domain.Policy
	if bboltStore != nil {
		cachedPol, err := bboltStore.LoadLastValid()
		if err != nil {
			logger.Warn("failed reading cached policy from bbolt; falling back to JSON file", "err", err)
		} else if cachedPol != nil {
			initialPolicy = cachedPol
			logger.Info("loaded cached policy from bbolt", "version", initialPolicy.Version)
		}
	}
	if initialPolicy == nil {
		var err error
		initialPolicy, err = storage.LoadPolicyFromFile(*policyPath)
		if err != nil {
			logger.Error("failed loading bootstrap policy", "path", *policyPath, "err", err)
			os.Exit(1)
		}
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	policyRepo := cache.NewMemoryPolicyRepository(initialPolicy)

	var bgWG sync.WaitGroup
	var dispatcher domain.AlertDispatcher

	if c2Enabled {
		c2Client := telemetry.NewC2Client(*c2URL, *c2Token, 10*time.Second)
		syncUC := application.NewSyncPolicyUseCase(c2Client, policyRepo, bboltStore, logger)
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			syncUC.Run(ctx, *syncInterval)
		}()

		asyncDisp := telemetry.NewAsyncDispatcher(telemetry.DispatcherConfig{
			Outbox: bboltStore,
			Sink:   c2Client,
			Logger: logger,
		})
		dispatcher = asyncDisp
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			asyncDisp.Run(ctx)
		}()
		logger.Info("C2 synchronization and bbolt store-and-forward enabled", "c2_url", *c2URL, "state_db", resolvedStateDB)
	} else {
		slogDisp := newSlogAlertDispatcher(256, logger)
		dispatcher = slogDisp
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			slogDisp.Run(ctx)
		}()
	}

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
		logger.Info("anjo-agent listening (explicit MITM proxy)", "addr", *listenAddr, "policy_version", initialPolicy.Version)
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
	bgWG.Wait()
}
