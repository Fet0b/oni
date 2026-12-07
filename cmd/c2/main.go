// Package main é o ponto de entrada do Plano de Controle (cmd/c2) do Anjo.
// Conecta PostgreSQL (migrations automáticas), cache write-through em RAM,
// casos de uso de aplicação, API REST modular (/api/v1/*) e Bot do Telegram SOC.
package main

import (
	"context"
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

	"github.com/Fet0b/anjo/internal/application"
	"github.com/Fet0b/anjo/internal/domain"
	"github.com/Fet0b/anjo/internal/infrastructure/c2api"
	"github.com/Fet0b/anjo/internal/infrastructure/cache"
	"github.com/Fet0b/anjo/internal/infrastructure/storage"
	"github.com/Fet0b/anjo/internal/infrastructure/storage/postgres"
	"github.com/Fet0b/anjo/internal/infrastructure/telegram"
)

func main() {
	listenAddr := flag.String("listen", envOrDefault("C2_LISTEN", ":9090"), "Endereço HTTP de escuta da API REST do C2 (ou env C2_LISTEN)")
	dbURL := flag.String("database-url", os.Getenv("DATABASE_URL"), "DSN PostgreSQL (ou env DATABASE_URL)")
	agentToken := flag.String("agent-token", os.Getenv("C2_AGENT_TOKEN"), "Bearer token dos agentes (ou env C2_AGENT_TOKEN)")
	adminToken := flag.String("admin-token", os.Getenv("C2_ADMIN_TOKEN"), "Bearer token administrativo SOC (ou env C2_ADMIN_TOKEN)")
	bootstrapPolicy := flag.String("bootstrap-policy", envOrDefault("C2_BOOTSTRAP_POLICY", "configs/policy.example.json"), "Política JSON inicial caso o banco esteja vazio (ou env C2_BOOTSTRAP_POLICY)")
	telegramToken := flag.String("telegram-token", os.Getenv("TELEGRAM_BOT_TOKEN"), "Token do Bot do Telegram (ou env TELEGRAM_BOT_TOKEN)")
	telegramChats := flag.String("telegram-chat-ids", os.Getenv("TELEGRAM_ALLOWED_CHAT_IDS"), "Lista de chat_ids autorizados separados por vírgula")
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
	if strings.TrimSpace(*agentToken) == "" || strings.TrimSpace(*adminToken) == "" {
		logger.Error("both agent-token and admin-token (or C2_AGENT_TOKEN / C2_ADMIN_TOKEN) are required")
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

	ingestUC := application.NewIngestAlertUseCase(alertStore, alertSink, 256, logger)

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
		Logger:       logger,
	})

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           router,
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		logger.Info("anjo-c2 control plane listening", "addr", *listenAddr, "policy_version", activePolicy.Version)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("c2 server stopped unexpectedly", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down c2 gracefully...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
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

// envOrDefault lê a variável de ambiente removendo espaços e retorna fallback quando vazia.
func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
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
