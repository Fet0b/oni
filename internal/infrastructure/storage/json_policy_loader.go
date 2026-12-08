// Package storage contém adaptadores de persistência e leitura de configurações
// concretas que implementam contratos de domínio.
package storage

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Fet0b/oni/internal/domain"
)

// policyDTO desacopla o formato de serialização JSON das structs internas do domínio.
type policyDTO struct {
	Version          string     `json:"version"`
	Mode             string     `json:"mode"`
	MonitoredDomains []string   `json:"monitored_domains"`
	BypassTLSDomains []string   `json:"bypass_tls_domains"`
	CaptureContext   *bool      `json:"capture_context,omitempty"`
	MaxContextBytes  int        `json:"max_context_bytes,omitempty"`
	RegexRules       []regexDTO `json:"regex_rules"`
}

type regexDTO struct {
	ID          string `json:"id"`
	Pattern     string `json:"pattern"`
	Action      string `json:"action"`
	Replacement string `json:"replacement,omitempty"`
}

// LoadPolicyFromFile lê um arquivo JSON do disco, valida a política e pré-compila as regexes.
func LoadPolicyFromFile(path string) (*domain.Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", path, err)
	}
	return ParsePolicyJSON(data)
}

// ParsePolicyJSON desserializa e valida um JSON de política retornando um agregado imutável.
func ParsePolicyJSON(data []byte) (*domain.Policy, error) {
	var dto policyDTO
	if err := json.Unmarshal(data, &dto); err != nil {
		return nil, fmt.Errorf("decode policy json: %w", err)
	}

	rules := make([]domain.RegexRule, 0, len(dto.RegexRules))
	for _, r := range dto.RegexRules {
		rules = append(rules, domain.RegexRule{
			ID:          r.ID,
			Pattern:     r.Pattern,
			Action:      domain.RuleAction(r.Action),
			Replacement: r.Replacement,
		})
	}

	pol, err := domain.NewPolicy(
		dto.Version,
		domain.PolicyMode(dto.Mode),
		dto.MonitoredDomains,
		dto.BypassTLSDomains,
		rules,
	)
	if err != nil {
		return nil, err
	}
	if err := pol.ConfigureContext(dto.CaptureContext, dto.MaxContextBytes); err != nil {
		return nil, err
	}
	return pol, nil
}
