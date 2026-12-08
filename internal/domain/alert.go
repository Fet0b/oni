package domain

import (
	"errors"
	"strings"
	"time"
)

// ErrAlertNotFound indica que o alerta solicitado não existe no repositório central.
var ErrAlertNotFound = errors.New("alert not found")

// DecisionAction representa o veredito final da inspeção de uma requisição.
type DecisionAction string

const (
	// DecisionAllow libera a requisição sem gerar incidente DLP.
	DecisionAllow DecisionAction = "allow"
	// DecisionAlertOnly libera a requisição intacta e notifica o SOC.
	DecisionAlertOnly DecisionAction = "alert_only"
	// DecisionBlock interrompe a requisição com HTTP 403 Forbidden e notifica o SOC.
	DecisionBlock DecisionAction = "block"
	// DecisionReplace encaminha o conteúdo com as credenciais substituídas e notifica o SOC.
	DecisionReplace DecisionAction = "replace"
)

// SecurityAlert representa um evento de telemetria gerado pelo motor DLP.
// MaskedSnippet é sempre mascarado; RawSecret carrega o(s) valor(es) original(is) em
// texto claro apenas para revelação/exportação auditada no Control Plane (Constituição IV).
// RawSecret NUNCA pode ser escrito em logs técnicos nem enviado a canais externos (Telegram).
type SecurityAlert struct {
	ID            string         `json:"id"`
	Timestamp     time.Time      `json:"timestamp"`
	Username      string         `json:"username"`
	Hostname      string         `json:"hostname"`
	URL           string         `json:"url"`
	PolicyVersion string         `json:"policy_version"`
	RuleIDs       []string       `json:"rule_ids"`
	Action        DecisionAction `json:"action"`
	MaskedSnippet string         `json:"masked_snippet"`
	// RawSecret: segredos únicos capturados, na ordem em que aparecem, separados por "\n".
	// Vazio em eventos legados.
	RawSecret string `json:"raw_secret,omitempty"`
	// SanitizedContext: recorte textual sanitizado ao redor da ocorrência (credenciais mascaradas/substituídas).
	SanitizedContext string `json:"sanitized_context,omitempty"`
	// ContextTruncated indica se o corpo textual original excedeu o limite configurado na política.
	ContextTruncated bool `json:"context_truncated,omitempty"`
	// HasRawSecret e HasContext são preenchidos apenas nas projeções leves do PostgreSQL
	// (AlertFilter.IncludeContext == false) para que a API liste indicadores booleanos
	// sem trafegar colunas TEXT extensas nem segredos em texto claro pela rede.
	HasRawSecret bool `json:"-"`
	HasContext   bool `json:"-"`
}

// MaskSecret aplica o padrão corporativo de privacidade (FR-014):
// exibe exclusivamente os 4 primeiros caracteres e substitui o restante por `*`;
// valores com até 4 caracteres são totalmente substituídos por `****`.
func MaskSecret(secret string) string {
	// Convertendo para []rune em vez de indexar bytes diretamente (secret[:4])
	// para não corromper caracteres UTF-8 multibyte (ex.: acentos).
	runes := []rune(secret)
	if len(runes) <= 4 {
		return "****"
	}
	return string(runes[:4]) + strings.Repeat("*", len(runes)-4)
}

// MaskURL mascara ocorrências de segredos detectados dentro da URL (path/query)
// antes que o alerta deixe a estação ou seja gravado no banco local.
func MaskURL(rawURL string, secrets []string) string {
	masked := rawURL
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		masked = strings.ReplaceAll(masked, secret, MaskSecret(secret))
	}
	return masked
}
