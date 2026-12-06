package domain

import (
	"sort"
	"strings"
)

// MatchLocation indica em qual parte da requisição HTTP ocorreu a correspondência.
type MatchLocation string

const (
	LocationURL    MatchLocation = "url"
	LocationHeader MatchLocation = "header"
	LocationBody   MatchLocation = "body"
)

// RuleMatch registra detalhes de uma regra individual acionada durante a inspeção.
type RuleMatch struct {
	RuleID          string
	EffectiveAction RuleAction
	Location        MatchLocation
	MaskedSnippet   string
}

// InspectionRequest é a representação pura (desacoplada de net/http) dos dados
// extraídos de uma requisição web para avaliação pelo motor DLP.
type InspectionRequest struct {
	Host          string
	Method        string
	URL           string
	Headers       map[string][]string
	BodySample    []byte
	BodyTruncated bool
	Username      string
	Hostname      string
}

// InspectionDecision consolida o veredito final, as regras acionadas e a URL mascarada.
type InspectionDecision struct {
	Action        DecisionAction
	MatchedRules  []RuleMatch
	PrimaryRuleID string
	MaskedURL     string
}

// Evaluate analisa URL, cabeçalhos e amostra do corpo contra todas as regras pré-compiladas.
// Quando múltiplas regras casam na mesma requisição (FR-010), `block` prevalece sobre `alert_only`.
func (p *Policy) Evaluate(req InspectionRequest) InspectionDecision {
	decision := InspectionDecision{
		Action:    DecisionAllow,
		MaskedURL: req.URL,
	}
	if p == nil || p.DecideDomain(req.Host) != DomainInspect || len(p.RegexRules) == 0 {
		return decision
	}

	// Ordenamos as chaves de cabeçalho para garantir avaliação determinística,
	// já que a iteração sobre map em Go tem ordem propositalmente aleatória.
	headerKeys := make([]string, 0, len(req.Headers))
	for k := range req.Headers {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)

	var urlSecrets []string
	bodyText := string(req.BodySample)

	for _, rule := range p.RegexRules {
		effAction := rule.Action
		if p.Mode == PolicyModeAlertOnly {
			effAction = RuleActionAlertOnly
		}

		if matches := rule.FindAllString(req.URL); len(matches) > 0 {
			urlSecrets = append(urlSecrets, matches...)
			decision.MatchedRules = append(decision.MatchedRules, RuleMatch{
				RuleID:          rule.ID,
				EffectiveAction: effAction,
				Location:        LocationURL,
				MaskedSnippet:   MaskSecret(matches[0]),
			})
		}

		for _, key := range headerKeys {
			for _, val := range req.Headers[key] {
				headerLine := key + ": " + val
				if matches := rule.FindAllString(headerLine); len(matches) > 0 {
					decision.MatchedRules = append(decision.MatchedRules, RuleMatch{
						RuleID:          rule.ID,
						EffectiveAction: effAction,
						Location:        LocationHeader,
						MaskedSnippet:   MaskSecret(matches[0]),
					})
				}
			}
		}

		if bodyText != "" {
			if matches := rule.FindAllString(bodyText); len(matches) > 0 {
				decision.MatchedRules = append(decision.MatchedRules, RuleMatch{
					RuleID:          rule.ID,
					EffectiveAction: effAction,
					Location:        LocationBody,
					MaskedSnippet:   MaskSecret(matches[0]),
				})
			}
		}
	}

	if len(decision.MatchedRules) == 0 {
		return decision
	}

	if len(urlSecrets) > 0 {
		decision.MaskedURL = MaskURL(req.URL, urlSecrets)
	}

	// Resolução de conflito: qualquer match efetivo `block` promove toda a decisão para block.
	firstAlertID := ""
	for _, m := range decision.MatchedRules {
		if m.EffectiveAction == RuleActionBlock {
			decision.Action = DecisionBlock
			decision.PrimaryRuleID = m.RuleID
			return decision
		}
		if firstAlertID == "" {
			firstAlertID = m.RuleID
		}
	}

	decision.Action = DecisionAlertOnly
	decision.PrimaryRuleID = firstAlertID
	return decision
}

// UniqueRuleIDs retorna os IDs únicos das regras acionadas preservando a ordem.
func (d InspectionDecision) UniqueRuleIDs() []string {
	seen := make(map[string]struct{}, len(d.MatchedRules))
	ids := make([]string, 0, len(d.MatchedRules))
	for _, m := range d.MatchedRules {
		if _, ok := seen[m.RuleID]; ok {
			continue
		}
		seen[m.RuleID] = struct{}{}
		ids = append(ids, m.RuleID)
	}
	return ids
}

// PrimarySnippet retorna o trecho mascarado associado à regra determinante.
func (d InspectionDecision) PrimarySnippet() string {
	for _, m := range d.MatchedRules {
		if m.RuleID == d.PrimaryRuleID && strings.TrimSpace(m.MaskedSnippet) != "" {
			return m.MaskedSnippet
		}
	}
	if len(d.MatchedRules) > 0 {
		return d.MatchedRules[0].MaskedSnippet
	}
	return ""
}
