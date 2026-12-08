package telegram

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Fet0b/oni/internal/application"
	"github.com/Fet0b/oni/internal/domain"
	"github.com/Fet0b/oni/internal/infrastructure/cache"
)

type fakeAlertStore struct{}

func (fakeAlertStore) SaveIdempotent(context.Context, domain.SecurityAlert) (bool, error) {
	return true, nil
}

func (fakeAlertStore) Query(context.Context, domain.AlertFilter) ([]domain.SecurityAlert, error) {
	return []domain.SecurityAlert{{ID: "evt-1"}}, nil
}

func (fakeAlertStore) GetByID(context.Context, string) (*domain.SecurityAlert, error) {
	return nil, domain.ErrAlertNotFound
}

func TestTelegramAlertFormattingAndSend(t *testing.T) {
	var mu sync.Mutex
	var receivedTexts []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChatID int64  `json:"chat_id"`
			Text   string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		receivedTexts = append(receivedTexts, body.Text)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := NewClient("secret-bot-token", []int64{1001}, srv.URL)
	err := client.Send(context.Background(), domain.SecurityAlert{
		ID:            "evt-1",
		Timestamp:     time.Date(2026, 12, 6, 1, 45, 0, 0, time.UTC),
		Username:      `CORP\joao.silva`,
		Hostname:      "WKS-FIN-042",
		URL:           "https://pastebin.com/api/api_post.php",
		PolicyVersion: "2026-12-06-v1",
		RuleIDs:       []string{"AWS_KEY"},
		Action:        domain.DecisionBlock,
		MaskedSnippet: "AKIA****************",
	})
	if err != nil {
		t.Fatalf("Send error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(receivedTexts) != 1 {
		t.Fatalf("expected 1 message, got %d", len(receivedTexts))
	}
	msg := receivedTexts[0]
	for _, expected := range []string{
		"🚨 [DLP BLOCK] Regra: AWS_KEY",
		`👤 Usuário: CORP\joao.silva`,
		"💻 Host: WKS-FIN-042",
		"🔎 Trecho: AKIA****************",
		"📋 Política: 2026-12-06-v1",
	} {
		if !strings.Contains(msg, expected) {
			t.Fatalf("alert text %q missing %q", msg, expected)
		}
	}
}

func TestTelegramBotPollerAllowlistAndCommands(t *testing.T) {
	initial, _ := domain.NewPolicy("v1", domain.PolicyModeBlock, []string{"pastebin.com"}, nil, nil)
	repo := cache.NewMemoryPolicyRepository(initial)
	manageUC := application.NewManagePolicyUseCase(repo)
	ingestUC := application.NewIngestAlertUseCase(fakeAlertStore{}, nil, 0, nil)

	poller := NewBotPoller(nil, []int64{99999}, manageUC, ingestUC, nil)
	ctx := context.Background()

	// Chat não autorizado deve ser ignorado.
	reply, ok := poller.HandleCommand(ctx, 11111, "/mode alert_only")
	if ok || reply != "" || repo.GetActive().Mode != domain.PolicyModeBlock {
		t.Fatalf("unauthorized chat was not blocked: ok=%v reply=%q", ok, reply)
	}

	// /status autorizado.
	reply, ok = poller.HandleCommand(ctx, 99999, "/status")
	if !ok || !strings.Contains(reply, "Versão: v1") || !strings.Contains(reply, "Alertas recentes (<=500): 1") {
		t.Fatalf("unexpected /status reply: %q", reply)
	}

	// /mode alert_only autorizado.
	reply, ok = poller.HandleCommand(ctx, 99999, "/mode alert_only")
	if !ok || repo.GetActive().Mode != domain.PolicyModeAlertOnly {
		t.Fatalf("/mode failed: %q", reply)
	}

	// /add_domain e /remove_domain.
	_, _ = poller.HandleCommand(ctx, 99999, "/add_domain *.transfer.sh")
	if len(repo.GetActive().MonitoredDomains) != 2 {
		t.Fatalf("expected 2 monitored domains, got %v", repo.GetActive().MonitoredDomains)
	}
	_, _ = poller.HandleCommand(ctx, 99999, "/remove_domain pastebin.com")
	if len(repo.GetActive().MonitoredDomains) != 1 || repo.GetActive().MonitoredDomains[0] != "*.transfer.sh" {
		t.Fatalf("unexpected domains after remove: %v", repo.GetActive().MonitoredDomains)
	}

	// /add_rule com regex inválida deve falhar sem alterar regras.
	reply, _ = poller.HandleCommand(ctx, 99999, "/add_rule BAD block [unclosed")
	if !strings.Contains(reply, "Erro ao adicionar regra") {
		t.Fatalf("expected error on invalid regex, got %q", reply)
	}

	// /add_rule válido e /remove_rule.
	reply, _ = poller.HandleCommand(ctx, 99999, "/add_rule CORP_KEY block CORP-[0-9]{8}")
	if !strings.Contains(reply, "Regra CORP_KEY adicionada") || len(repo.GetActive().RegexRules) != 1 {
		t.Fatalf("unexpected /add_rule reply: %q", reply)
	}
	reply, _ = poller.HandleCommand(ctx, 99999, "/remove_rule CORP_KEY")
	if !strings.Contains(reply, "Regra CORP_KEY removida") || len(repo.GetActive().RegexRules) != 0 {
		t.Fatalf("unexpected /remove_rule reply: %q", reply)
	}
}

func TestTelegramClientRedactsTokenInErrors(t *testing.T) {
	const secretToken = "999999999:SUPER_SECRET_BOT_TOKEN_1234567890"
	client := NewClient(secretToken, []int64{1001}, "http://127.0.0.1:1")

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	if err := client.SendText(ctx, 1001, "test"); err == nil {
		t.Fatal("expected error from unreachable SendText endpoint")
	} else if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("SendText leaked bot token in error: %v", err)
	}

	if _, err := client.GetUpdates(ctx, 0, 1); err == nil {
		t.Fatal("expected error from unreachable GetUpdates endpoint")
	} else if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("GetUpdates leaked bot token in error: %v", err)
	}
}

// TestTelegramNeverEmitsRawSecret garante que notificações ao Telegram permaneçam
// estritamente mascaradas mesmo quando SecurityAlert carrega RawSecret e SanitizedContext (Constituição IV).
func TestTelegramNeverEmitsRawSecret(t *testing.T) {
	const rawSecret = "sk-projSuperSecretValue9876543210"
	const sanitizedCtx = "Prompt completo sigiloso com [CREDENCIAL_REMOVIDA] que nunca deve ir para o Telegram"
	var mu sync.Mutex
	var messages []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		messages = append(messages, body.Text)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := NewClient("bot-token", []int64{1001}, srv.URL)
	actions := []domain.DecisionAction{
		domain.DecisionBlock,
		domain.DecisionReplace,
		domain.DecisionAlertOnly,
	}
	for i, act := range actions {
		alert := domain.SecurityAlert{
			ID:               "evt-tg-" + string(act),
			Timestamp:        time.Date(2026, 12, 8, 9, i, 0, 0, time.UTC),
			Username:         `CORP\joao`,
			Hostname:         "WKS-01",
			URL:              "https://api.openai.com/v1/chat",
			PolicyVersion:    "v2",
			RuleIDs:          []string{"OPENAI_KEY"},
			Action:           act,
			MaskedSnippet:    "sk-p*****************************",
			RawSecret:        rawSecret,
			SanitizedContext: sanitizedCtx,
			ContextTruncated: true,
		}
		formatted := FormatAlert(alert)
		if strings.Contains(formatted, rawSecret) {
			t.Fatalf("FormatAlert(%s) leaked RawSecret: %q", act, formatted)
		}
		if strings.Contains(formatted, sanitizedCtx) || strings.Contains(formatted, "Prompt completo sigiloso") {
			t.Fatalf("FormatAlert(%s) leaked SanitizedContext: %q", act, formatted)
		}
		if !strings.Contains(formatted, alert.MaskedSnippet) {
			t.Fatalf("FormatAlert(%s) missing MaskedSnippet: %q", act, formatted)
		}
		if err := client.Send(context.Background(), alert); err != nil {
			t.Fatalf("Send(%s) error: %v", act, err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(messages) != len(actions) {
		t.Fatalf("sent %d messages, want %d", len(messages), len(actions))
	}
	for _, msg := range messages {
		if strings.Contains(msg, rawSecret) {
			t.Fatalf("Telegram message leaked RawSecret: %q", msg)
		}
		if strings.Contains(msg, sanitizedCtx) || strings.Contains(msg, "Prompt completo sigiloso") {
			t.Fatalf("Telegram message leaked SanitizedContext: %q", msg)
		}
	}
}
