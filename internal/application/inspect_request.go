// Package application contém os casos de uso que orquestram o domínio
// usando apenas as interfaces (portas) definidas em internal/domain.
package application

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

// InspectRequestUseCase executa a avaliação DLP no caminho crítico (Data Plane).
// Mantém decisão 100% local lendo apenas a política em RAM e enfileirando
// alertas de forma não-bloqueante.
type InspectRequestUseCase struct {
	policies   domain.PolicyRepository
	dispatcher domain.AlertDispatcher
	identity   domain.IdentityResolver
	seq        atomic.Uint64 // Contador lock-free seguro para múltiplas goroutines simultâneas.
}

// NewInspectRequestUseCase constrói o caso de uso por injeção de dependências.
func NewInspectRequestUseCase(
	policies domain.PolicyRepository,
	dispatcher domain.AlertDispatcher,
	identity domain.IdentityResolver,
) *InspectRequestUseCase {
	return &InspectRequestUseCase{
		policies:   policies,
		dispatcher: dispatcher,
		identity:   identity,
	}
}

// Execute avalia uma requisição web contra a política ativa em memória.
// Caso haja violação (`block` ou `alert_only`), constrói o SecurityAlert já
// mascarado e o despacha assincronamente sem bloquear a resposta ao cliente.
func (uc *InspectRequestUseCase) Execute(req domain.InspectionRequest) domain.InspectionDecision {
	policy := uc.policies.GetActive()
	if policy == nil {
		// Fail-open seguro na ausência de política inicial carregada.
		return domain.InspectionDecision{
			Action:    domain.DecisionAllow,
			MaskedURL: req.URL,
		}
	}

	if req.Username == "" && uc.identity != nil {
		req.Username = uc.identity.CurrentUser()
	}
	if req.Hostname == "" && uc.identity != nil {
		req.Hostname = uc.identity.Hostname()
	}

	decision := policy.Evaluate(req)
	if decision.Action == domain.DecisionAllow {
		return decision
	}

	if uc.dispatcher != nil {
		now := time.Now().UTC()
		idNum := uc.seq.Add(1)
		alert := domain.SecurityAlert{
			ID:            fmt.Sprintf("evt-%d-%d", now.UnixNano(), idNum),
			Timestamp:     now,
			Username:      req.Username,
			Hostname:      req.Hostname,
			URL:           decision.MaskedURL,
			PolicyVersion: policy.Version,
			RuleIDs:       decision.UniqueRuleIDs(),
			Action:        decision.Action,
			MaskedSnippet: decision.PrimarySnippet(),
			// Segredos em texto claro vão apenas ao Control Plane (fila bbolt + HTTPS); nunca para logs.
			RawSecret:        strings.Join(decision.CapturedSecrets(), "\n"),
			SanitizedContext: decision.SanitizedContext,
			ContextTruncated: decision.ContextTruncated,
		}
		// Descarte controlado se o buffer estiver saturado: Data Plane nunca trava.
		_ = uc.dispatcher.Enqueue(alert)
	}

	return decision
}
