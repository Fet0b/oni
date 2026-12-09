// Package main é a camada de interface/bootstrap (cmd/agent) responsável por
// carregar configurações, realizar injeção de dependências entre as camadas DDD
// e gerenciar o ciclo de vida gracioso do processo (interativo ou Windows Service).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Fet0b/oni/internal/application"
	"github.com/Fet0b/oni/internal/domain"
	"github.com/Fet0b/oni/internal/infrastructure/cache"
	"github.com/Fet0b/oni/internal/infrastructure/identity"
	"github.com/Fet0b/oni/internal/infrastructure/proxy"
	"github.com/Fet0b/oni/internal/infrastructure/storage"
	"github.com/Fet0b/oni/internal/infrastructure/telemetry"
	"github.com/Fet0b/oni/internal/infrastructure/windivert"
	"github.com/Fet0b/oni/internal/infrastructure/winsvc"
)

type agentConfig struct {
	listenAddr             string
	policyPath             string
	caCertPath             string
	caKeyPath              string
	maxBodyBytes           int64
	genCA                  bool
	stateDBPath            string
	c2URL                  string
	c2Token                string
	syncInterval           time.Duration
	maxPendingAlerts       int
	transparent            bool
	transparentHTTPListen  string
	transparentHTTPSListen string
	serviceName            string
	logFile                string
	logMaxBytes            int64
	logMaxBackups          int
}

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
	c2URL := flag.String("c2-url", os.Getenv("ONI_C2_URL"), "URL base do servidor C2 (ex.: http://127.0.0.1:9090)")
	c2Token := flag.String("c2-token", os.Getenv("C2_AGENT_TOKEN"), "Bearer token do agente para autenticar no C2")
	syncInterval := flag.Duration("sync-interval", 60*time.Second, "Intervalo de sincronização condicional de política com o C2")
	maxPendingAlerts := flag.Int("max-pending-alerts", storage.DefaultMaxPendingAlerts, "Teto de alertas retidos offline no bbolt")

	transparent := flag.Bool("transparent", false, "Ativa interceptação transparente portas 80/443 via WinDivert (Windows, requer Admin)")
	transparentHTTPListen := flag.String("transparent-http-listen", ":18080", "Endereço local dual-stack de escuta transparente HTTP (porta 80)")
	transparentHTTPSListen := flag.String("transparent-https-listen", ":18443", "Endereço local dual-stack de escuta transparente HTTPS/SNI (porta 443)")

	serviceName := flag.String("service-name", winsvc.DefaultServiceName, "Nome do Serviço do Windows registrado no SCM")
	logFile := flag.String("log-file", "", "Caminho opcional do arquivo de log estruturado (recomendado em Windows Service)")
	logMaxBytes := flag.Int64("log-max-bytes", defaultLogMaxBytes, "Tamanho máximo em bytes antes de rotacionar --log-file (padrão 10 MB)")
	logMaxBackups := flag.Int("log-max-backups", defaultLogMaxBackups, "Quantidade máxima de backups rotacionados de --log-file")
	flag.Parse()

	cfg := agentConfig{
		listenAddr:             *listenAddr,
		policyPath:             *policyPath,
		caCertPath:             *caCertPath,
		caKeyPath:              *caKeyPath,
		maxBodyBytes:           *maxBodyBytes,
		genCA:                  *genCA,
		stateDBPath:            *stateDBPath,
		c2URL:                  *c2URL,
		c2Token:                *c2Token,
		syncInterval:           *syncInterval,
		maxPendingAlerts:       *maxPendingAlerts,
		transparent:            *transparent,
		transparentHTTPListen:  *transparentHTTPListen,
		transparentHTTPSListen: *transparentHTTPSListen,
		serviceName:            *serviceName,
		logFile:                *logFile,
		logMaxBytes:            *logMaxBytes,
		logMaxBackups:          *logMaxBackups,
	}

	logWriter, closeLog, err := openLogWriter(cfg.logFile, cfg.logMaxBytes, cfg.logMaxBackups)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed opening log file %q: %v\n", cfg.logFile, err)
		os.Exit(1)
	}
	defer func() {
		_ = closeLog()
	}()

	logger := slog.New(slog.NewTextHandler(logWriter, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if err := winsvc.Run(cfg.serviceName, logger, func(ctx context.Context, ready func()) error {
		return runAgent(ctx, cfg, logger, ready)
	}); err != nil {
		logger.Error("oni-agent terminated with error", "err", err)
		os.Exit(1)
	}
}

func runAgent(ctx context.Context, cfg agentConfig, logger *slog.Logger, ready func()) error {
	c2Enabled := strings.TrimSpace(cfg.c2URL) != ""
	resolvedStateDB := strings.TrimSpace(cfg.stateDBPath)
	if c2Enabled && resolvedStateDB == "" {
		resolvedStateDB = "data/agent-state.db"
	}

	var bboltStore *storage.BBoltStore
	if resolvedStateDB != "" {
		var err error
		bboltStore, err = storage.OpenBBoltStore(resolvedStateDB, cfg.maxPendingAlerts)
		if err != nil {
			return fmt.Errorf("open bbolt state db %q: %w", resolvedStateDB, err)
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
		initialPolicy, err = storage.LoadPolicyFromFile(cfg.policyPath)
		if err != nil {
			return fmt.Errorf("load bootstrap policy %q: %w", cfg.policyPath, err)
		}
	}

	if cfg.genCA {
		if _, err := os.Stat(cfg.caCertPath); errors.Is(err, os.ErrNotExist) {
			certPEM, keyPEM, genErr := proxy.GenerateSelfSignedCA("Oni Corporate Root CA (Dev)")
			if genErr != nil {
				return fmt.Errorf("generate dev CA: %w", genErr)
			}
			if writeErr := proxy.WriteCAFiles(cfg.caCertPath, cfg.caKeyPath, certPEM, keyPEM); writeErr != nil {
				return fmt.Errorf("write dev CA files: %w", writeErr)
			}
			logger.Info("generated development Root CA", "cert", cfg.caCertPath, "key", cfg.caKeyPath)
		}
	}

	ca, err := proxy.LoadCertAuthority(cfg.caCertPath, cfg.caKeyPath)
	if err != nil {
		return fmt.Errorf("load Root CA (use --gen-ca for dev or provide valid PEM files): %w", err)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var errMu sync.Mutex
	var runErr error
	recordFailure := func(cause error) {
		errMu.Lock()
		if runErr == nil {
			runErr = cause
		}
		errMu.Unlock()
		cancelRun()
	}

	policyRepo := cache.NewMemoryPolicyRepository(initialPolicy)

	var bgWG sync.WaitGroup
	var dispatcher domain.AlertDispatcher

	if c2Enabled {
		c2Client := telemetry.NewC2Client(cfg.c2URL, cfg.c2Token, 10*time.Second)
		syncUC := application.NewSyncPolicyUseCase(c2Client, policyRepo, bboltStore, logger)
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			syncUC.Run(runCtx, cfg.syncInterval)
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
			asyncDisp.Run(runCtx)
		}()
		logger.Info("C2 synchronization and bbolt store-and-forward enabled", "c2_url", cfg.c2URL, "state_db", resolvedStateDB)
	} else {
		slogDisp := newSlogAlertDispatcher(256, logger)
		dispatcher = slogDisp
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			slogDisp.Run(runCtx)
		}()
	}

	var natTable *windivert.NATTable
	var redirector *windivert.Redirector
	var transparentHTTPPort, transparentHTTPSPort uint16
	if cfg.transparent {
		var portErr error
		transparentHTTPPort, portErr = parseListenPort(cfg.transparentHTTPListen)
		if portErr != nil {
			return fmt.Errorf("invalid --transparent-http-listen %q: %w", cfg.transparentHTTPListen, portErr)
		}
		transparentHTTPSPort, portErr = parseListenPort(cfg.transparentHTTPSListen)
		if portErr != nil {
			return fmt.Errorf("invalid --transparent-https-listen %q: %w", cfg.transparentHTTPSListen, portErr)
		}
		natTable = windivert.NewNATTable()
		var redirErr error
		redirector, redirErr = windivert.NewRedirector(windivert.Config{
			HTTPProxyPort:  transparentHTTPPort,
			HTTPSProxyPort: transparentHTTPSPort,
			NAT:            natTable,
			Logger:         logger,
		})
		if redirErr != nil {
			return fmt.Errorf("initialize transparent WinDivert redirector: %w", redirErr)
		}
	}

	idResolver := identity.NewSystemResolver()
	inspectUC := application.NewInspectRequestUseCase(policyRepo, dispatcher, idResolver)

	proxyCfg := proxy.Config{
		CA:              ca,
		Policies:        policyRepo,
		Inspector:       inspectUC,
		MaxInspectBytes: cfg.maxBodyBytes,
		Logger:          logger,
	}
	if natTable != nil {
		proxyCfg.OriginalDst = natTable
	}

	proxyHandler, err := proxy.NewServer(proxyCfg)
	if err != nil {
		return fmt.Errorf("initialize proxy server: %w", err)
	}

	var explicitSrv *http.Server
	var transparentHTTPSrv *http.Server
	var transparentTLSListener net.Listener

	if cfg.transparent {
		var listenErr error
		transparentHTTPLn, listenErr := net.Listen("tcp", cfg.transparentHTTPListen)
		if listenErr != nil {
			return fmt.Errorf("bind transparent HTTP listener %q: %w", cfg.transparentHTTPListen, listenErr)
		}
		transparentTLSListener, listenErr = net.Listen("tcp", cfg.transparentHTTPSListen)
		if listenErr != nil {
			_ = transparentHTTPLn.Close()
			return fmt.Errorf("bind transparent HTTPS listener %q: %w", cfg.transparentHTTPSListen, listenErr)
		}

		transparentHTTPSrv = &http.Server{
			Addr:              cfg.transparentHTTPListen,
			Handler:           proxyHandler.TransparentHTTPHandler(),
			ReadHeaderTimeout: 15 * time.Second,
		}
		go func() {
			logger.Info("oni-agent transparent HTTP listener active", "addr", cfg.transparentHTTPListen)
			if err := transparentHTTPSrv.Serve(transparentHTTPLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("transparent HTTP server stopped unexpectedly", "err", err)
				recordFailure(fmt.Errorf("transparent HTTP server: %w", err))
			}
		}()

		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			logger.Info("oni-agent transparent HTTPS/SNI listener active", "addr", cfg.transparentHTTPSListen)
			if err := proxyHandler.ServeTransparentHTTPS(runCtx, transparentTLSListener); err != nil {
				logger.Error("transparent HTTPS server stopped unexpectedly", "err", err)
				recordFailure(fmt.Errorf("transparent HTTPS server: %w", err))
			}
		}()

		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			logger.Info("starting WinDivert transparent redirector (ports 80/443)", "pid", os.Getpid())
			if err := redirector.Start(runCtx); err != nil {
				logger.Error("windivert redirector failed", "err", err)
				recordFailure(fmt.Errorf("windivert redirector: %w", err))
			}
		}()
	} else {
		explicitLn, listenErr := net.Listen("tcp", cfg.listenAddr)
		if listenErr != nil {
			return fmt.Errorf("bind explicit proxy listener %q: %w", cfg.listenAddr, listenErr)
		}
		explicitSrv = &http.Server{
			Addr:              cfg.listenAddr,
			Handler:           proxyHandler,
			ReadHeaderTimeout: 15 * time.Second,
		}
		go func() {
			logger.Info("oni-agent listening (explicit MITM proxy)", "addr", cfg.listenAddr, "policy_version", initialPolicy.Version)
			if err := explicitSrv.Serve(explicitLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("proxy server stopped unexpectedly", "err", err)
				recordFailure(fmt.Errorf("explicit proxy server: %w", err))
			}
		}()
	}

	if ready != nil {
		ready()
	}

	<-runCtx.Done()
	logger.Info("shutting down gracefully...")
	// Fail-Open prioritário: fecha os handles WinDivert antes de encerrar os listeners locais.
	if redirector != nil {
		_ = redirector.Close()
	}
	if transparentTLSListener != nil {
		_ = transparentTLSListener.Close()
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if explicitSrv != nil {
		_ = explicitSrv.Shutdown(shutdownCtx)
	}
	if transparentHTTPSrv != nil {
		_ = transparentHTTPSrv.Shutdown(shutdownCtx)
	}
	bgWG.Wait()

	errMu.Lock()
	defer errMu.Unlock()
	return runErr
}

func openLogWriter(path string, maxBytes int64, maxBackups int) (io.Writer, func() error, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return os.Stdout, func() error { return nil }, nil
	}
	rotator, err := newRotatingLogWriter(trimmed, maxBytes, maxBackups)
	if err != nil {
		return nil, nil, err
	}
	return rotator, rotator.Close, nil
}

func parseListenPort(addr string) (uint16, error) {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0, fmt.Errorf("parse host:port: %w", err)
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 {
		return 0, fmt.Errorf("invalid TCP port %q", portStr)
	}
	return uint16(p), nil
}
