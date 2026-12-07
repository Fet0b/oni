package telegram

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/Fet0b/oni/internal/application"
	"github.com/Fet0b/oni/internal/domain"
)

// BotPoller recebe comandos administrativos do SOC via Telegram long-polling
// aplicando estrita validação de allowlist por chat_id.
type BotPoller struct {
	client       *Client
	allowedChats map[int64]struct{}
	managePolicy *application.ManagePolicyUseCase
	ingestAlert  *application.IngestAlertUseCase
	logger       *slog.Logger
}

// NewBotPoller cria o processador de comandos do Bot do Telegram.
func NewBotPoller(
	client *Client,
	allowedChatIDs []int64,
	managePolicy *application.ManagePolicyUseCase,
	ingestAlert *application.IngestAlertUseCase,
	logger *slog.Logger,
) *BotPoller {
	if logger == nil {
		logger = slog.Default()
	}
	allowed := make(map[int64]struct{}, len(allowedChatIDs))
	for _, id := range allowedChatIDs {
		allowed[id] = struct{}{}
	}
	return &BotPoller{
		client:       client,
		allowedChats: allowed,
		managePolicy: managePolicy,
		ingestAlert:  ingestAlert,
		logger:       logger,
	}
}

// Run inicia o loop de long-polling até que ctx seja cancelado.
func (b *BotPoller) Run(ctx context.Context) {
	if b.client == nil || b.client.token == "" {
		return
	}
	var offset int64
	for {
		if ctx.Err() != nil {
			return
		}
		updates, err := b.client.GetUpdates(ctx, offset, 20)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			b.logger.Warn("telegram getUpdates error", "err", err)
			timer := time.NewTimer(3 * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}

		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			if upd.Message == nil || strings.TrimSpace(upd.Message.Text) == "" {
				continue
			}
			reply, authorized := b.HandleCommand(ctx, upd.Message.Chat.ID, upd.Message.Text)
			if !authorized || reply == "" {
				continue
			}
			if err := b.client.SendText(ctx, upd.Message.Chat.ID, reply); err != nil {
				b.logger.Warn("failed sending telegram command reply", "chat_id", upd.Message.Chat.ID, "err", err)
			}
		}
	}
}

// HandleCommand valida o chat_id na allowlist e executa o comando nos mesmos casos
// de uso da API REST (ManagePolicy / IngestAlert).
func (b *BotPoller) HandleCommand(ctx context.Context, chatID int64, rawText string) (reply string, authorized bool) {
	if _, ok := b.allowedChats[chatID]; !ok {
		b.logger.Warn("ignored telegram command from unauthorized chat_id", "chat_id", chatID)
		return "", false
	}

	text := strings.TrimSpace(rawText)
	if !strings.HasPrefix(text, "/") {
		return "", true
	}

	fields := strings.Fields(text)
	cmd := strings.ToLower(strings.Split(fields[0], "@")[0])

	switch cmd {
	case "/status":
		p := b.managePolicy.GetActive()
		if p == nil {
			return "Nenhuma política ativa carregada.", true
		}
		alertCount := 0
		if b.ingestAlert != nil {
			if alerts, err := b.ingestAlert.Query(ctx, domain.AlertFilter{Limit: 500}); err == nil {
				alertCount = len(alerts)
			}
		}
		return fmt.Sprintf(
			"Oni Control Plane Status\nVersão: %s\nModo: %s\nDomínios monitorados: %d\nBypass TLS: %d\nRegras regex: %d\nAlertas recentes (<=500): %d",
			p.Version, p.Mode, len(p.MonitoredDomains), len(p.BypassTLSDomains), len(p.RegexRules), alertCount,
		), true

	case "/policy":
		p := b.managePolicy.GetActive()
		if p == nil {
			return "Nenhuma política ativa carregada.", true
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "Política %s (modo: %s)\n", p.Version, p.Mode)
		fmt.Fprintf(&sb, "Monitorados: %v\n", p.MonitoredDomains)
		fmt.Fprintf(&sb, "Bypass TLS: %v\n", p.BypassTLSDomains)
		fmt.Fprintf(&sb, "Regras (%d):\n", len(p.RegexRules))
		for _, r := range p.RegexRules {
			fmt.Fprintf(&sb, "- %s [%s]: %s\n", r.ID, r.Action, r.Pattern)
		}
		return strings.TrimSpace(sb.String()), true

	case "/mode":
		if len(fields) != 2 {
			return "Uso: /mode <block|alert_only>", true
		}
		updated, err := b.managePolicy.SetMode(domain.PolicyMode(fields[1]))
		if err != nil {
			return "Erro ao alterar modo: " + err.Error(), true
		}
		return fmt.Sprintf("Modo alterado para %s (política %s).", updated.Mode, updated.Version), true

	case "/add_domain":
		if len(fields) != 2 {
			return "Uso: /add_domain <dominio>", true
		}
		updated, err := b.managePolicy.AddMonitoredDomain(fields[1])
		if err != nil {
			return "Erro ao adicionar domínio: " + err.Error(), true
		}
		return fmt.Sprintf("Domínio adicionado. Nova versão: %s.", updated.Version), true

	case "/remove_domain":
		if len(fields) != 2 {
			return "Uso: /remove_domain <dominio>", true
		}
		updated, err := b.managePolicy.RemoveMonitoredDomain(fields[1])
		if err != nil {
			return "Erro ao remover domínio: " + err.Error(), true
		}
		return fmt.Sprintf("Domínio removido. Nova versão: %s.", updated.Version), true

	case "/add_rule":
		// Formato: /add_rule <id> <action> <regex (pode conter espaços)>
		parts := strings.SplitN(text, " ", 4)
		if len(parts) < 4 {
			return "Uso: /add_rule <id> <block|alert_only> <regex>", true
		}
		rule := domain.RegexRule{
			ID:      strings.TrimSpace(parts[1]),
			Action:  domain.RuleAction(strings.TrimSpace(parts[2])),
			Pattern: strings.TrimSpace(parts[3]),
		}
		updated, err := b.managePolicy.AddRule(rule)
		if err != nil {
			return "Erro ao adicionar regra: " + err.Error(), true
		}
		return fmt.Sprintf("Regra %s adicionada. Nova versão: %s.", rule.ID, updated.Version), true

	case "/remove_rule":
		if len(fields) != 2 {
			return "Uso: /remove_rule <id>", true
		}
		updated, err := b.managePolicy.RemoveRule(fields[1])
		if err != nil {
			return "Erro ao remover regra: " + err.Error(), true
		}
		return fmt.Sprintf("Regra %s removida. Nova versão: %s.", fields[1], updated.Version), true

	default:
		return "Comando desconhecido. Disponíveis: /status, /policy, /mode, /add_domain, /remove_domain, /add_rule, /remove_rule", true
	}
}
