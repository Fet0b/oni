// Package main é o ponto de entrada do Plano de Controle (cmd/c2) do Oni.
// Conecta PostgreSQL (migrations automáticas), cache write-through em RAM,
// casos de uso de aplicação, API REST modular (/api/v1/*) e Bot do Telegram SOC.
package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Fet0b/oni/internal/application"
	"github.com/Fet0b/oni/internal/domain"
	"github.com/Fet0b/oni/internal/infrastructure/c2api"
	"github.com/Fet0b/oni/internal/infrastructure/c2web"
	"github.com/Fet0b/oni/internal/infrastructure/cache"
	"github.com/Fet0b/oni/internal/infrastructure/promptparser"
	"github.com/Fet0b/oni/internal/infrastructure/storage"
	"github.com/Fet0b/oni/internal/infrastructure/storage/postgres"
	"github.com/Fet0b/oni/internal/infrastructure/telegram"
)

type webExposureMode string

const (
	webModeDisabled   webExposureMode = "disabled"
	webModeIntegrated webExposureMode = "integrated"
	webModeDedicated  webExposureMode = "dedicated"
)

func main() {
	listenAddr := flag.String("listen", envOrDefault("C2_LISTEN", ":9090"), "Endereço HTTP de escuta da API REST do C2 (ou env C2_LISTEN)")
	dbURL := flag.String("database-url", os.Getenv("DATABASE_URL"), "DSN PostgreSQL (ou env DATABASE_URL)")
	agentToken := flag.String("agent-token", os.Getenv("C2_AGENT_TOKEN"), "Bearer token dos agentes (ou env C2_AGENT_TOKEN)")
	adminToken := flag.String("admin-token", os.Getenv("C2_ADMIN_TOKEN"), "Bearer token administrativo SOC (ou env C2_ADMIN_TOKEN)")
	bootstrapPolicy := flag.String("bootstrap-policy", envOrDefault("C2_BOOTSTRAP_POLICY", "configs/policy.example.json"), "Política JSON inicial caso o banco esteja vazio (ou env C2_BOOTSTRAP_POLICY)")
	telegramToken := flag.String("telegram-token", os.Getenv("TELEGRAM_BOT_TOKEN"), "Token do Bot do Telegram (ou env TELEGRAM_BOT_TOKEN)")
	telegramChats := flag.String("telegram-chat-ids", os.Getenv("TELEGRAM_ALLOWED_CHAT_IDS"), "Lista de chat_ids autorizados separados por vírgula")
	webUI := flag.Bool("web-ui", envBoolOrDefault("C2_WEB_UI", true), "Habilita a interface web administrativa do SOC (ou env C2_WEB_UI)")
	webListenAddr := flag.String("web-listen", envOrDefault("C2_WEB_LISTEN", ""), "Endereço HTTP dedicado à interface web do SOC (ou env C2_WEB_LISTEN; vazio = mesma porta de --listen)")
	healthcheck := flag.Bool("healthcheck", false, "Executa verificação local em /healthz e sai com 0 (saudável) ou 1 (falha)")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	// Modo sonda para contêineres distroless (sem curl/wget/shell):
	// avalia antes da validação de tokens/banco para permitir HEALTHCHECK autônomo.
	if *healthcheck {
		hcCtx, hcCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer hcCancel()
		if err := runHealthcheck(hcCtx, healthcheckURL(*listenAddr)); err != nil {
			logger.Error("c2 healthcheck failed", "err", err)
			os.Exit(1)
		}
		return
	}

	if strings.TrimSpace(*dbURL) == "" {
		logger.Error("database-url (or DATABASE_URL) is required")
		os.Exit(1)
	}
	if err := validateAuthTokens(*agentToken, *adminToken); err != nil {
		logger.Error("invalid authentication token configuration", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	bootCtx, bootCancel := context.WithTimeout(ctx, 15*time.Second)
	pool, err := postgres.OpenPool(bootCtx, *dbURL)
	if err != nil {
		bootCancel()
		logger.Error("failed connecting to PostgreSQL", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := postgres.RunMigrations(bootCtx, pool); err != nil {
		bootCancel()
		logger.Error("failed running PostgreSQL migrations", "err", err)
		os.Exit(1)
	}

	policyStore := postgres.NewPolicyStore(pool)
	activePolicy, err := policyStore.LoadActive(bootCtx)
	if err != nil {
		bootCancel()
		logger.Error("failed loading active policy from PostgreSQL", "err", err)
		os.Exit(1)
	}
	if activePolicy == nil {
		seedPolicy, seedErr := storage.LoadPolicyFromFile(*bootstrapPolicy)
		if seedErr != nil {
			bootCancel()
			logger.Error("database has no active policy and bootstrap policy failed", "path", *bootstrapPolicy, "err", seedErr)
			os.Exit(1)
		}
		if saveErr := policyStore.SaveContext(bootCtx, seedPolicy); saveErr != nil {
			bootCancel()
			logger.Error("failed seeding initial policy into PostgreSQL", "err", saveErr)
			os.Exit(1)
		}
		activePolicy = seedPolicy
		logger.Info("seeded initial policy into PostgreSQL", "version", activePolicy.Version)
	}
	bootCancel()

	policyCache, err := cache.NewCachedPolicyStore(policyStore, activePolicy)
	if err != nil {
		logger.Error("failed initializing write-through policy cache", "err", err)
		os.Exit(1)
	}

	alertStore := postgres.NewAlertStore(pool)
	auditUC := application.NewAuditUseCase(postgres.NewAuditStore(pool))
	manageUC := application.NewManagePolicyUseCase(policyCache)

	var tgClient *telegram.Client
	var alertSink domain.AlertSink
	chatIDs, err := parseChatIDs(*telegramChats)
	if err != nil {
		logger.Error("invalid TELEGRAM_ALLOWED_CHAT_IDS", "err", err)
		os.Exit(1)
	}
	if strings.TrimSpace(*telegramToken) != "" && len(chatIDs) > 0 {
		tgClient = telegram.NewClient(strings.TrimSpace(*telegramToken), chatIDs, "")
		alertSink = tgClient
		logger.Info("telegram SOC integration enabled", "allowed_chats", len(chatIDs))
	} else {
		logger.Info("telegram integration disabled (TELEGRAM_BOT_TOKEN or TELEGRAM_ALLOWED_CHAT_IDS not set)")
	}

	ingestUC := application.NewIngestAlertUseCase(alertStore, alertSink, 256, logger).
		WithAudit(auditUC).
		WithPromptExtractor(promptparser.NewDefaultRegistry())

	var bgWG sync.WaitGroup
	if alertSink != nil {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			ingestUC.Run(ctx)
		}()
	}
	if tgClient != nil {
		poller := telegram.NewBotPoller(tgClient, chatIDs, manageUC, ingestUC, logger)
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			poller.Run(ctx)
		}()
	}

	router := c2api.NewRouter(c2api.RouterConfig{
		Auth: c2api.AuthConfig{
			AgentToken: *agentToken,
			AdminToken: *adminToken,
		},
		PolicyCache:  policyCache,
		ManagePolicy: manageUC,
		IngestAlert:  ingestUC,
		Audit:        auditUC,
		Logger:       logger,
	})

	var webHandler http.Handler
	if *webUI {
		var webErr error
		webHandler, webErr = c2web.NewHandler()
		if webErr != nil {
			logger.Error("failed initializing embedded c2 web ui", "err", webErr)
			os.Exit(1)
		}
	}

	mainHandler, dedicatedHandler, webMode := buildC2Handlers(router, webHandler, *webUI, *listenAddr, *webListenAddr)

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           mainHandler,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	var webSrv *http.Server
	if dedicatedHandler != nil {
		webSrv = &http.Server{
			Addr:              strings.TrimSpace(*webListenAddr),
			Handler:           dedicatedHandler,
			ReadHeaderTimeout: 15 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
	}

	// Em Go, múltiplos http.Server podem compartilhar exatamente as mesmas instâncias
	// em memória (PolicyCache, ManagePolicy, IngestAlert) rodando em goroutines
	// independentes e sendo encerrados em conjunto via context.Context + Shutdown.
	go func() {
		logger.Info("oni-c2 control plane listening",
			"addr", *listenAddr,
			"policy_version", activePolicy.Version,
			"web_ui_mode", string(webMode),
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("c2 server stopped unexpectedly", "err", err)
			stop()
		}
	}()

	if webSrv != nil {
		go func() {
			logger.Info("oni-c2 dedicated web console listening", "web_addr", webSrv.Addr)
			if err := webSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("c2 dedicated web server stopped unexpectedly", "err", err)
				stop()
			}
		}()
	}

	<-ctx.Done()
	logger.Info("shutting down c2 gracefully...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	if webSrv != nil {
		_ = webSrv.Shutdown(shutdownCtx)
	}
	bgWG.Wait()
}

func parseChatIDs(raw string) ([]int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	ids := make([]int64, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		id, err := strconv.ParseInt(trimmed, 10, 64)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// validateAuthTokens exige tokens preenchidos e distintos entre agente e administrador
// usando comparação em tempo constante para preservar segregação de privilégio.
func validateAuthTokens(agentToken, adminToken string) error {
	agent := strings.TrimSpace(agentToken)
	admin := strings.TrimSpace(adminToken)
	if agent == "" || admin == "" {
		return errors.New("both agent-token and admin-token (or C2_AGENT_TOKEN / C2_ADMIN_TOKEN) are required")
	}
	if subtle.ConstantTimeCompare([]byte(agent), []byte(admin)) == 1 {
		return errors.New("C2_AGENT_TOKEN and C2_ADMIN_TOKEN must be distinct")
	}
	return nil
}

// envOrDefault lê a variável de ambiente removendo espaços e retorna fallback quando vazia.
func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// envBoolOrDefault interpreta booleanos de ambiente (true/false/1/0) com fallback seguro.
func envBoolOrDefault(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback
	}
	return parsed
}

// resolveWebExposureMode determina o modo operacional da interface web a partir
// da habilitação e dos endereços de escuta configurados.
func resolveWebExposureMode(enabled bool, apiListen, webListen string) webExposureMode {
	if !enabled {
		return webModeDisabled
	}
	apiNorm := strings.TrimSpace(apiListen)
	webNorm := strings.TrimSpace(webListen)
	if webNorm == "" || webNorm == apiNorm {
		return webModeIntegrated
	}
	return webModeDedicated
}

// buildC2Handlers monta os handlers HTTP dos listeners principal e dedicado ao SOC
// garantindo que o listener principal nunca exponha a interface web nos modos
// disabled e dedicated.
func buildC2Handlers(
	apiHandler http.Handler,
	webHandler http.Handler,
	enabled bool,
	apiListen string,
	webListen string,
) (mainHandler, dedicatedHandler http.Handler, mode webExposureMode) {
	mode = resolveWebExposureMode(enabled, apiListen, webListen)
	switch mode {
	case webModeDisabled:
		return apiHandler, nil, webModeDisabled
	case webModeDedicated:
		return apiHandler, c2web.NewCompositeHandler(apiHandler, webHandler), webModeDedicated
	default:
		return c2web.NewCompositeHandler(apiHandler, webHandler), nil, webModeIntegrated
	}
}

// healthcheckURL converte um endereço de escuta (ex.: ":9090" ou "0.0.0.0:9090")
// para uma URL local de loopback consultável pela sonda do contêiner.
func healthcheckURL(listenAddr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || strings.TrimSpace(port) == "" {
		return "http://127.0.0.1:9090/healthz"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz"
}

// runHealthcheck executa um GET limitado por context.Context em /healthz.
// Em Go, sempre fechamos resp.Body com defer para liberar a conexão TCP do pool.
func runHealthcheck(ctx context.Context, targetURL string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return fmt.Errorf("create healthcheck request: %w", err)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request %s: %w", targetURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected healthcheck status: %d", resp.StatusCode)
	}
	return nil
}
