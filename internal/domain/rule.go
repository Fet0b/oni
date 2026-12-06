// Package domain contém as entidades, value objects, regras de negócio puras
// e portas (interfaces) do núcleo DLP/SWG, sem nenhuma dependência externa.
package domain

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// RuleAction define o comportamento aplicado quando uma regra de regex casa.
type RuleAction string

const (
	// RuleActionBlock interrompe o tráfego imediatamente e retorna 403 Forbidden.
	RuleActionBlock RuleAction = "block"
	// RuleActionAlertOnly permite a entrega do payload original e gera telemetria.
	RuleActionAlertOnly RuleAction = "alert_only"
)

// Erros sentinela do domínio permitem que camadas superiores identifiquem
// causas específicas com errors.Is() sem acoplar a mensagens de texto.
var (
	ErrEmptyRuleID        = errors.New("rule id must not be empty")
	ErrEmptyRulePattern   = errors.New("rule pattern must not be empty")
	ErrInvalidRuleAction  = errors.New("invalid rule action (expected block or alert_only)")
	ErrInvalidRuleRegex   = errors.New("invalid regular expression")
	ErrDuplicateRuleID    = errors.New("duplicate rule id in policy")
	ErrEmptyPolicyVersion = errors.New("policy version must not be empty")
	ErrInvalidPolicyMode  = errors.New("invalid policy mode (expected block or alert_only)")
)

// RegexRule representa uma regra de detecção DLP com expressão regular pré-compilada.
// Em Go, manter o campo `compiled` não-exportado (letra minúscula) impede que código
// externo sobrescreva ou use a regex antes da validação/compilação.
type RegexRule struct {
	ID       string         `json:"id"`
	Pattern  string         `json:"pattern"`
	Action   RuleAction     `json:"action"`
	compiled *regexp.Regexp // Pré-compilada no carregamento para evitar custo no Data Plane.
}

// NewRegexRule cria, valida e pré-compila uma regra RE2.
// A pré-compilação garante que falhas de sintaxe rejeitem a política no Control Plane
// antes de chegar ao caminho crítico de inspeção (Data Plane).
func NewRegexRule(id, pattern string, action RuleAction) (RegexRule, error) {
	rule := RegexRule{
		ID:      strings.TrimSpace(id),
		Pattern: pattern,
		Action:  action,
	}
	if err := rule.Compile(); err != nil {
		return RegexRule{}, err
	}
	return rule, nil
}

// Compile valida os campos da regra e compila a expressão regular RE2.
// Usa pointer receiver `(r *RegexRule)` porque precisa mutar o campo `r.compiled`
// na struct original do chamador, e não em uma cópia por valor.
func (r *RegexRule) Compile() error {
	r.ID = strings.TrimSpace(r.ID)
	if r.ID == "" {
		return ErrEmptyRuleID
	}
	if strings.TrimSpace(r.Pattern) == "" {
		return fmt.Errorf("%w: rule %q", ErrEmptyRulePattern, r.ID)
	}
	if r.Action != RuleActionBlock && r.Action != RuleActionAlertOnly {
		return fmt.Errorf("%w: rule %q got %q", ErrInvalidRuleAction, r.ID, r.Action)
	}

	re, err := regexp.Compile(r.Pattern)
	if err != nil {
		// fmt.Errorf com %w encapsula o erro original para preservar ErrInvalidRuleRegex
		// na cadeia verificável por errors.Is().
		return fmt.Errorf("%w (%s): %v", ErrInvalidRuleRegex, r.ID, err)
	}
	r.compiled = re
	return nil
}

// Compiled retorna a expressão regular pré-compilada (pode ser nil se não compilada).
func (r RegexRule) Compiled() *regexp.Regexp {
	return r.compiled
}

// FindAllString retorna todas as correspondências da regra no texto informado.
func (r RegexRule) FindAllString(input string) []string {
	if r.compiled == nil || input == "" {
		return nil
	}
	return r.compiled.FindAllString(input, -1)
}
