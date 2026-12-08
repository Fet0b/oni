package domain

import (
	"fmt"
	"net"
	"strings"
)

// PolicyMode define o modo global de atuação da política de segurança.
type PolicyMode string

const (
	// PolicyModeBlock aplica a ação configurada de cada regra (block, replace ou alert_only).
	PolicyModeBlock PolicyMode = "block"
	// PolicyModeAlertOnly suspende apenas regras block (rebaixadas para alert_only),
	// mantendo ativas as regras replace em trânsito (FR-008).
	PolicyModeAlertOnly PolicyMode = "alert_only"
)

// DomainDecision indica o tratamento de rede/TLS para um host de destino.
type DomainDecision uint8

const (
	// DomainBypassTLS tunela a conexão sem quebrar TLS (precedência máxima).
	DomainBypassTLS DomainDecision = iota
	// DomainInspect exige inspeção HTTP/HTTPS contra as regras DLP.
	DomainInspect
	// DomainPassThrough encaminha sem inspecionar regras DLP (fora de monitored_domains).
	DomainPassThrough
)

// Policy é o agregado raiz da configuração DLP ativa na estação e no C2.
// Após criada via NewPolicy, é tratada como imutável para permitir leitura
// concorrente segura por múltiplas goroutines do Data Plane.
type Policy struct {
	Version          string      `json:"version"`
	Mode             PolicyMode  `json:"mode"`
	MonitoredDomains []string    `json:"monitored_domains"`
	BypassTLSDomains []string    `json:"bypass_tls_domains"`
	RegexRules       []RegexRule `json:"regex_rules"`
}

// NewPolicy valida todos os invariantes, normaliza domínios e pré-compila todas
// as expressões regulares antes de retornar uma instância pronta para o cache.
func NewPolicy(version string, mode PolicyMode, monitored, bypass []string, rules []RegexRule) (*Policy, error) {
	v := strings.TrimSpace(version)
	if v == "" {
		return nil, ErrEmptyPolicyVersion
	}
	if mode != PolicyModeBlock && mode != PolicyModeAlertOnly {
		return nil, fmt.Errorf("%w: got %q", ErrInvalidPolicyMode, mode)
	}

	normMonitored := normalizeDomainList(monitored)
	normBypass := normalizeDomainList(bypass)

	seenIDs := make(map[string]struct{}, len(rules))
	compiledRules := make([]RegexRule, 0, len(rules))
	for _, r := range rules {
		if err := r.Compile(); err != nil {
			return nil, err
		}
		if _, exists := seenIDs[r.ID]; exists {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateRuleID, r.ID)
		}
		seenIDs[r.ID] = struct{}{}
		compiledRules = append(compiledRules, r)
	}

	return &Policy{
		Version:          v,
		Mode:             mode,
		MonitoredDomains: normMonitored,
		BypassTLSDomains: normBypass,
		RegexRules:       compiledRules,
	}, nil
}

// DecideDomain determina se um host sofre bypass TLS, inspeção DLP ou passthrough.
// Precedência obrigatória (FR-005 e FR-006):
//  1. BypassTLSDomains sempre vence.
//  2. Se MonitoredDomains estiver vazia, inspeciona todos os demais domínios.
//  3. Caso contrário, inspeciona apenas se houver match em MonitoredDomains.
func (p *Policy) DecideDomain(rawHost string) DomainDecision {
	if p == nil {
		return DomainPassThrough
	}
	host := NormalizeHost(rawHost)
	if host == "" {
		return DomainPassThrough
	}

	for _, pattern := range p.BypassTLSDomains {
		if MatchDomainPattern(host, pattern) {
			return DomainBypassTLS
		}
	}

	if len(p.MonitoredDomains) == 0 {
		return DomainInspect
	}

	for _, pattern := range p.MonitoredDomains {
		if MatchDomainPattern(host, pattern) {
			return DomainInspect
		}
	}

	return DomainPassThrough
}

// NormalizeHost remove porta, colchetes IPv6, espaços e ponto final, e converte para lowercase.
func NormalizeHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if h == "" {
		return ""
	}
	if hostOnly, _, err := net.SplitHostPort(h); err == nil {
		h = hostOnly
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return h
}

// MatchDomainPattern verifica correspondência exata ou por subdomínio curinga (`*.dominio.com`).
// Exige o ponto separador para que `*.transfer.sh` não aceite `badtransfer.sh`.
func MatchDomainPattern(host, pattern string) bool {
	h := NormalizeHost(host)
	pat := NormalizeHost(pattern)
	if h == "" || pat == "" {
		return false
	}
	if strings.HasPrefix(pat, "*.") {
		suffix := strings.TrimPrefix(pat, "*.")
		if suffix == "" {
			return false
		}
		return strings.HasSuffix(h, "."+suffix)
	}
	return h == pat
}

func normalizeDomainList(domains []string) []string {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		raw := strings.TrimSpace(strings.ToLower(d))
		// Preserva o prefixo "*." durante a normalização de porta/ponto final.
		if strings.HasPrefix(raw, "*.") {
			suffix := NormalizeHost(strings.TrimPrefix(raw, "*."))
			if suffix != "" {
				out = append(out, "*."+suffix)
			}
			continue
		}
		if norm := NormalizeHost(raw); norm != "" {
			out = append(out, norm)
		}
	}
	return out
}
