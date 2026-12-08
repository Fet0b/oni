package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// AuditAction identifica a ação administrativa sensível registrada em Logs de Auditoria.
type AuditAction string

const (
	// AuditRevealSecret: revelação/cópia de credencial em texto claro (POST /alerts/{id}/reveal).
	AuditRevealSecret AuditAction = "reveal_secret"
	// AuditExportAlerts: exportação CSV/JSON de alertas com texto claro.
	AuditExportAlerts AuditAction = "export_alerts"
	// AuditPublishPolicy: publicação de nova política (PUT /policy).
	AuditPublishPolicy AuditAction = "publish_policy"
)

// Tipos de alvo (AuditEvent.TargetType).
const (
	AuditTargetAlert       = "alert"
	AuditTargetAlertExport = "alert_export"
	AuditTargetPolicy      = "policy"
)

// Limites de consulta (AuditFilter.Limit), alinhados a AlertFilter.
const (
	DefaultAuditLimit = 50
	MaxAuditLimit     = 500
)

var (
	ErrInvalidAuditAction = errors.New("invalid audit action")
	ErrEmptyAuditActor    = errors.New("audit actor must not be empty")
	ErrEmptyAuditTarget   = errors.New("audit target type and id must not be empty")
)

// Valid informa se a ação é uma das três permitidas.
func (a AuditAction) Valid() bool {
	return a == AuditRevealSecret || a == AuditExportAlerts || a == AuditPublishPolicy
}

// AuditEvent é o registro imutável de uma ação administrativa sensível.
// Details guarda apenas metadados não sensíveis: nunca segredos nem tokens Bearer.
type AuditEvent struct {
	ID         string         `json:"id"`
	OccurredAt time.Time      `json:"occurred_at"`
	Actor      string         `json:"actor"`
	Action     AuditAction    `json:"action"`
	TargetType string         `json:"target_type"`
	TargetID   string         `json:"target_id"`
	Details    map[string]any `json:"details"`
}

// NewAuditEvent valida os invariantes e normaliza o evento (UTC, Details nunca nil).
func NewAuditEvent(id, actor string, action AuditAction, targetType, targetID string, details map[string]any, now time.Time) (AuditEvent, error) {
	if !action.Valid() {
		return AuditEvent{}, fmt.Errorf("%w: %q", ErrInvalidAuditAction, action)
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		return AuditEvent{}, ErrEmptyAuditActor
	}
	targetType = strings.TrimSpace(targetType)
	targetID = strings.TrimSpace(targetID)
	if targetType == "" || targetID == "" {
		return AuditEvent{}, ErrEmptyAuditTarget
	}
	if details == nil {
		details = map[string]any{}
	}
	return AuditEvent{
		ID:         strings.TrimSpace(id),
		OccurredAt: now.UTC(),
		Actor:      actor,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Details:    details,
	}, nil
}

// AuditFilter define os parâmetros de consulta de Logs de Auditoria.
type AuditFilter struct {
	Action     AuditAction
	TargetType string
	TargetID   string
	Limit      int
}

// Normalize valida Action e aplica o limite padrão (50) e máximo (500).
func (f AuditFilter) Normalize() (AuditFilter, error) {
	if f.Action != "" && !f.Action.Valid() {
		return AuditFilter{}, fmt.Errorf("%w: %q", ErrInvalidAuditAction, f.Action)
	}
	if f.Limit <= 0 {
		f.Limit = DefaultAuditLimit
	}
	if f.Limit > MaxAuditLimit {
		f.Limit = MaxAuditLimit
	}
	f.TargetType = strings.TrimSpace(f.TargetType)
	f.TargetID = strings.TrimSpace(f.TargetID)
	return f, nil
}
