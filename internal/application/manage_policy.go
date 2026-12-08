package application

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

var (
	// ErrNoActivePolicy indica que nenhuma política foi carregada ainda no repositório.
	ErrNoActivePolicy = errors.New("no active policy loaded")
	// ErrRuleNotFound indica que o ID informado não existe na política ativa.
	ErrRuleNotFound = errors.New("regex rule not found")
	// ErrDomainNotFound indica que o domínio informado não está em monitored_domains.
	ErrDomainNotFound = errors.New("monitored domain not found")
)

// ManagePolicyUseCase centraliza leitura e mutações administrativas da política ativa
// no Plano de Controle (C2), sendo compartilhado pela API REST e pelo Bot do Telegram.
type ManagePolicyUseCase struct {
	repo       domain.PolicyRepository
	mu         sync.Mutex // Serializa mutações read-modify-write evitando lost updates.
	seq        atomic.Uint64
	versionGen func() string
}

// NewManagePolicyUseCase cria o caso de uso de gestão de políticas.
func NewManagePolicyUseCase(repo domain.PolicyRepository) *ManagePolicyUseCase {
	uc := &ManagePolicyUseCase{repo: repo}
	uc.versionGen = func() string {
		return fmt.Sprintf("%s-v%d", time.Now().UTC().Format("20060102T150405Z"), uc.seq.Add(1))
	}
	return uc
}

// GetActive retorna a política ativa atual do repositório.
func (uc *ManagePolicyUseCase) GetActive() *domain.Policy {
	if uc.repo == nil {
		return nil
	}
	return uc.repo.GetActive()
}

// ReplacePolicy valida e publica integralmente uma nova política (ex.: PUT /api/v1/policy).
func (uc *ManagePolicyUseCase) ReplacePolicy(p *domain.Policy) (*domain.Policy, error) {
	if p == nil {
		return nil, errors.New("policy must not be nil")
	}
	uc.mu.Lock()
	defer uc.mu.Unlock()

	validated, err := domain.NewPolicy(
		p.Version,
		p.Mode,
		p.MonitoredDomains,
		p.BypassTLSDomains,
		p.RegexRules,
	)
	if err != nil {
		return nil, err
	}
	if err := validated.ConfigureContext(p.CaptureContext, p.MaxContextBytes); err != nil {
		return nil, err
	}
	if err := uc.repo.Save(validated); err != nil {
		return nil, err
	}
	return validated, nil
}

// SetMode altera o modo global ("block" ou "alert_only") gerando uma nova versão.
func (uc *ManagePolicyUseCase) SetMode(mode domain.PolicyMode) (*domain.Policy, error) {
	uc.mu.Lock()
	defer uc.mu.Unlock()

	cur := uc.repo.GetActive()
	if cur == nil {
		return nil, ErrNoActivePolicy
	}

	next, err := domain.NewPolicy(
		uc.nextVersion(cur.Version),
		mode,
		append([]string(nil), cur.MonitoredDomains...),
		append([]string(nil), cur.BypassTLSDomains...),
		cloneRules(cur.RegexRules),
	)
	if err != nil {
		return nil, err
	}
	if err := next.ConfigureContext(cur.CaptureContext, cur.MaxContextBytes); err != nil {
		return nil, err
	}
	if err := uc.repo.Save(next); err != nil {
		return nil, err
	}
	return next, nil
}

// AddMonitoredDomain adiciona um domínio (ou curinga *.dominio.com) a monitored_domains.
func (uc *ManagePolicyUseCase) AddMonitoredDomain(pattern string) (*domain.Policy, error) {
	uc.mu.Lock()
	defer uc.mu.Unlock()

	cur := uc.repo.GetActive()
	if cur == nil {
		return nil, ErrNoActivePolicy
	}

	norm := normalizePatternInput(pattern)
	if norm == "" {
		return nil, errors.New("domain pattern must not be empty")
	}

	monitored := append([]string(nil), cur.MonitoredDomains...)
	for _, existing := range monitored {
		if existing == norm {
			return cur, nil
		}
	}
	monitored = append(monitored, norm)

	next, err := domain.NewPolicy(
		uc.nextVersion(cur.Version),
		cur.Mode,
		monitored,
		append([]string(nil), cur.BypassTLSDomains...),
		cloneRules(cur.RegexRules),
	)
	if err != nil {
		return nil, err
	}
	if err := next.ConfigureContext(cur.CaptureContext, cur.MaxContextBytes); err != nil {
		return nil, err
	}
	if err := uc.repo.Save(next); err != nil {
		return nil, err
	}
	return next, nil
}

// RemoveMonitoredDomain remove um domínio de monitored_domains.
func (uc *ManagePolicyUseCase) RemoveMonitoredDomain(pattern string) (*domain.Policy, error) {
	uc.mu.Lock()
	defer uc.mu.Unlock()

	cur := uc.repo.GetActive()
	if cur == nil {
		return nil, ErrNoActivePolicy
	}

	norm := normalizePatternInput(pattern)
	filtered := make([]string, 0, len(cur.MonitoredDomains))
	removed := false
	for _, existing := range cur.MonitoredDomains {
		if existing == norm {
			removed = true
			continue
		}
		filtered = append(filtered, existing)
	}
	if !removed {
		return nil, fmt.Errorf("%w: %q", ErrDomainNotFound, pattern)
	}

	next, err := domain.NewPolicy(
		uc.nextVersion(cur.Version),
		cur.Mode,
		filtered,
		append([]string(nil), cur.BypassTLSDomains...),
		cloneRules(cur.RegexRules),
	)
	if err != nil {
		return nil, err
	}
	if err := next.ConfigureContext(cur.CaptureContext, cur.MaxContextBytes); err != nil {
		return nil, err
	}
	if err := uc.repo.Save(next); err != nil {
		return nil, err
	}
	return next, nil
}

// AddRule valida/compila uma nova regra de regex e a inclui (ou substitui pelo mesmo ID).
func (uc *ManagePolicyUseCase) AddRule(rule domain.RegexRule) (*domain.Policy, error) {
	uc.mu.Lock()
	defer uc.mu.Unlock()

	cur := uc.repo.GetActive()
	if cur == nil {
		return nil, ErrNoActivePolicy
	}

	rules := make([]domain.RegexRule, 0, len(cur.RegexRules)+1)
	replaced := false
	targetID := strings.TrimSpace(rule.ID)
	for _, r := range cur.RegexRules {
		if r.ID == targetID {
			rules = append(rules, rule)
			replaced = true
			continue
		}
		rules = append(rules, r)
	}
	if !replaced {
		rules = append(rules, rule)
	}

	next, err := domain.NewPolicy(
		uc.nextVersion(cur.Version),
		cur.Mode,
		append([]string(nil), cur.MonitoredDomains...),
		append([]string(nil), cur.BypassTLSDomains...),
		rules,
	)
	if err != nil {
		return nil, err
	}
	if err := next.ConfigureContext(cur.CaptureContext, cur.MaxContextBytes); err != nil {
		return nil, err
	}
	if err := uc.repo.Save(next); err != nil {
		return nil, err
	}
	return next, nil
}

// RemoveRule remove uma regra de regex pelo ID e gera nova versão da política.
func (uc *ManagePolicyUseCase) RemoveRule(ruleID string) (*domain.Policy, error) {
	uc.mu.Lock()
	defer uc.mu.Unlock()

	cur := uc.repo.GetActive()
	if cur == nil {
		return nil, ErrNoActivePolicy
	}

	targetID := strings.TrimSpace(ruleID)
	rules := make([]domain.RegexRule, 0, len(cur.RegexRules))
	removed := false
	for _, r := range cur.RegexRules {
		if r.ID == targetID {
			removed = true
			continue
		}
		rules = append(rules, r)
	}
	if !removed {
		return nil, fmt.Errorf("%w: %q", ErrRuleNotFound, ruleID)
	}

	next, err := domain.NewPolicy(
		uc.nextVersion(cur.Version),
		cur.Mode,
		append([]string(nil), cur.MonitoredDomains...),
		append([]string(nil), cur.BypassTLSDomains...),
		rules,
	)
	if err != nil {
		return nil, err
	}
	if err := next.ConfigureContext(cur.CaptureContext, cur.MaxContextBytes); err != nil {
		return nil, err
	}
	if err := uc.repo.Save(next); err != nil {
		return nil, err
	}
	return next, nil
}

func (uc *ManagePolicyUseCase) nextVersion(current string) string {
	v := uc.versionGen()
	if v == current {
		return fmt.Sprintf("%s-%d", v, uc.seq.Add(1))
	}
	return v
}

func cloneRules(src []domain.RegexRule) []domain.RegexRule {
	out := make([]domain.RegexRule, len(src))
	for i, r := range src {
		out[i] = domain.RegexRule{
			ID:          r.ID,
			Pattern:     r.Pattern,
			Action:      r.Action,
			Replacement: r.Replacement,
		}
	}
	return out
}

func normalizePatternInput(raw string) string {
	trimmed := strings.TrimSpace(strings.ToLower(raw))
	if strings.HasPrefix(trimmed, "*.") {
		suffix := domain.NormalizeHost(strings.TrimPrefix(trimmed, "*."))
		if suffix == "" {
			return ""
		}
		return "*." + suffix
	}
	return domain.NormalizeHost(trimmed)
}
