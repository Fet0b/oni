// Package telegram implementa a entrega de alertas mascarados ao SOC e o
// long-polling de comandos administrativos via Telegram Bot API usando apenas stdlib.
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

const defaultAPIBaseURL = "https://api.telegram.org"

// Update representa uma atualização recebida via getUpdates da Telegram Bot API.
type Update struct {
	UpdateID int64    `json:"update_id"`
	Message  *Message `json:"message,omitempty"`
}

// Message representa uma mensagem de texto recebida no chat do Bot.
type Message struct {
	MessageID int64  `json:"message_id"`
	Chat      Chat   `json:"chat"`
	Text      string `json:"text"`
}

// Chat identifica o chat/canal de origem no Telegram.
type Chat struct {
	ID int64 `json:"id"`
}

// Client implementa domain.AlertSink enviando alertas mascarados ao Telegram SOC.
type Client struct {
	token      string
	baseURL    string
	chatIDs    []int64
	httpClient *http.Client
}

// NewClient cria o cliente da Telegram Bot API. Nunca registra o token em logs.
func NewClient(token string, chatIDs []int64, baseURL string) *Client {
	if baseURL == "" {
		baseURL = defaultAPIBaseURL
	}
	return &Client{
		token:   token,
		baseURL: strings.TrimRight(baseURL, "/"),
		chatIDs: append([]int64(nil), chatIDs...),
		httpClient: &http.Client{
			Timeout: 35 * time.Second, // Suporta long-polling de 25s no getUpdates.
			Transport: &http.Transport{
				Proxy: nil,
			},
		},
	}
}

// FormatAlert formata o incidente seguindo exatamente contracts/telegram-bot.md.
func FormatAlert(alert domain.SecurityAlert) string {
	header := "🚨 [DLP BLOCK]"
	switch alert.Action {
	case domain.DecisionAlertOnly:
		header = "⚠️ [DLP ALERT]"
	case domain.DecisionReplace:
		header = "🔁 [DLP REPLACE]"
	}
	ruleList := strings.Join(alert.RuleIDs, ", ")
	if ruleList == "" {
		ruleList = "-"
	}
	return fmt.Sprintf(
		"%s Regra: %s\n👤 Usuário: %s\n💻 Host: %s\n🌐 URL: %s\n🔎 Trecho: %s\n📋 Política: %s\n🕒 Horário: %s",
		header,
		ruleList,
		alert.Username,
		alert.Hostname,
		alert.URL,
		alert.MaskedSnippet,
		alert.PolicyVersion,
		alert.Timestamp.UTC().Format(time.RFC3339),
	)
}

// Send entrega o alerta mascarado para todos os chats autorizados do SOC.
func (c *Client) Send(ctx context.Context, alert domain.SecurityAlert) error {
	if c.token == "" || len(c.chatIDs) == 0 {
		return nil
	}
	text := FormatAlert(alert)
	var errs []error
	for _, chatID := range c.chatIDs {
		if err := c.SendText(ctx, chatID, text); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// SendText envia uma mensagem de texto simples para um chat específico.
func (c *Client) SendText(ctx context.Context, chatID int64, text string) error {
	payload, err := json.Marshal(map[string]any{
		"chat_id": chatID,
		"text":    text,
	})
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", c.baseURL, c.token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return c.sanitizeError(err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return c.sanitizeError(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telegram sendMessage status %d", resp.StatusCode)
	}
	return nil
}

// GetUpdates consulta atualizações pendentes via long-polling.
func (c *Client) GetUpdates(ctx context.Context, offset int64, timeoutSeconds int) ([]Update, error) {
	endpoint := fmt.Sprintf("%s/bot%s/getUpdates?offset=%d&timeout=%d", c.baseURL, c.token, offset, timeoutSeconds)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, c.sanitizeError(err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, c.sanitizeError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("telegram getUpdates status %d", resp.StatusCode)
	}

	var envelope struct {
		OK     bool     `json:"ok"`
		Result []Update `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("decode telegram updates: %w", err)
	}
	return envelope.Result, nil
}

// sanitizeError remove a URL completa de *url.Error (retornada por net/http em
// timeouts ou falhas de conexão) e mascara ocorrências residuais do token do bot,
// impedindo vazamento da credencial em logs de aplicação (slog).
func (c *Client) sanitizeError(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		cause := ""
		if ue.Err != nil {
			cause = redactToken(ue.Err.Error(), c.token)
		}
		if cause == "" {
			cause = "request failed"
		}
		return fmt.Errorf("telegram %s failed: %s", ue.Op, cause)
	}
	return errors.New(redactToken(err.Error(), c.token))
}

func redactToken(msg, token string) string {
	if token == "" || msg == "" {
		return msg
	}
	return strings.ReplaceAll(msg, token, "[REDACTED]")
}
