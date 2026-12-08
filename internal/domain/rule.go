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
	// RuleActionReplace substitui in-place cada credencial casada pelo texto `Replacement`
	// da regra, encaminha o conteúdo sanitizado ao destino e gera telemetria.
	RuleActionReplace RuleAction = "replace"
)

// Erros sentinela do domínio permitem que camadas superiores identifiquem
// causas específicas com errors.Is() sem acoplar a mensagens de texto.
var (
	ErrEmptyRuleID       = errors.New("rule id must not be empty")
	ErrEmptyRulePattern  = errors.New("rule pattern must not be empty")
	ErrInvalidRuleAction = errors.New("invalid rule action (expected block, replace or alert_only)")
	// ErrEmptyRuleReplacement: regra `replace` exige texto substituto não vazio (RegexRule.Replacement).
	ErrEmptyRuleReplacement = errors.New("replace rule requires a non-empty replacement text")
	ErrInvalidRuleRegex     = errors.New("invalid regular expression")
	ErrDuplicateRuleID      = errors.New("duplicate rule id in policy")
	ErrEmptyPolicyVersion   = errors.New("policy version must not be empty")
	ErrInvalidPolicyMode    = errors.New("invalid policy mode (expected block or alert_only)")
	// ErrInvalidMaxContextBytes rejeita tamanhos de janela de contexto fora do intervalo seguro [256, 32768].
	ErrInvalidMaxContextBytes = errors.New("max_context_bytes must be between 256 and 32768")
)

// RegexRule representa uma regra de detecção DLP com expressão regular pré-compilada.
// Em Go, manter o campo `compiled` não-exportado (letra minúscula) impede que código
// externo sobrescreva ou use a regex antes da validação/compilação.
type RegexRule struct {
	ID          string         `json:"id"`
	Pattern     string         `json:"pattern"`
	Action      RuleAction     `json:"action"`
	Replacement string         `json:"replacement,omitempty"` // Obrigatório quando Action == replace.
	compiled    *regexp.Regexp // Pré-compilada no carregamento para evitar custo no Data Plane.
}

// NewReplaceRule cria e valida uma regra de substituição em trânsito.
func NewReplaceRule(id, pattern, replacement string) (RegexRule, error) {
	rule := RegexRule{
		ID:          strings.TrimSpace(id),
		Pattern:     pattern,
		Action:      RuleActionReplace,
		Replacement: replacement,
	}
	if err := rule.Compile(); err != nil {
		return RegexRule{}, err
	}
	return rule, nil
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
	if r.Action != RuleActionBlock && r.Action != RuleActionAlertOnly && r.Action != RuleActionReplace {
		return fmt.Errorf("%w: rule %q got %q", ErrInvalidRuleAction, r.ID, r.Action)
	}
	// Texto substituto vazio (ou só espaços) deixaria um buraco silencioso no prompt do usuário.
	if r.Action == RuleActionReplace && strings.TrimSpace(r.Replacement) == "" {
		return fmt.Errorf("%w: rule %q", ErrEmptyRuleReplacement, r.ID)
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

// FindAllStringIndex retorna os intervalos [início, fim) de cada correspondência, em ordem.
func (r RegexRule) FindAllStringIndex(input string) [][]int {
	if r.compiled == nil || input == "" {
		return nil
	}
	return r.compiled.FindAllStringIndex(input, -1)
}

// ReplaceAllLiteral substitui todas as correspondências pelo texto literal `repl`.
// ReplaceAllLiteralString (e não ReplaceAllString) impede que `$1`/`${nome}` no texto
// substituto sejam interpretados como backreferences da regex.
func (r RegexRule) ReplaceAllLiteral(input, repl string) string {
	if r.compiled == nil || input == "" {
		return input
	}
	return r.compiled.ReplaceAllLiteralString(input, repl)
}

// ReplaceAllFunc aplica uma função de sanitização (ex.: MaskSecret) sobre cada
// correspondência da regra dentro de `input`.
func (r RegexRule) ReplaceAllFunc(input string, fn func(string) string) string {
	if r.compiled == nil || input == "" || fn == nil {
		return input
	}
	return r.compiled.ReplaceAllStringFunc(input, fn)
}

// FindAllString retorna todas as correspondências da regra no texto informado.
func (r RegexRule) FindAllString(input string) []string {
	if r.compiled == nil || input == "" {
		return nil
	}
	return r.compiled.FindAllString(input, -1)
}
