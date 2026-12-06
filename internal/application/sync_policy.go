package application

import (
	"context"
	"log/slog"
	"time"

	"github.com/Fet0b/anjo/internal/domain"
)

// SyncPolicyUseCase orquestra a sincronização periódica de políticas entre
// o Plano de Controle (C2) e a estação endpoint sem bloquear o Data Plane.
type SyncPolicyUseCase struct {
	fetcher    domain.PolicyFetcher
	repo       domain.PolicyRepository
	localStore domain.LocalPolicyStore
	logger     *slog.Logger
}

// NewSyncPolicyUseCase constrói o caso de uso de sincronização de política.
func NewSyncPolicyUseCase(
	fetcher domain.PolicyFetcher,
	repo domain.PolicyRepository,
	localStore domain.LocalPolicyStore,
	logger *slog.Logger,
) *SyncPolicyUseCase {
	if logger == nil {
		logger = slog.Default()
	}
	return &SyncPolicyUseCase{
		fetcher:    fetcher,
		repo:       repo,
		localStore: localStore,
		logger:     logger,
	}
}

// SyncOnce consulta o C2 usando a versão atual (ETag / If-None-Match).
// Caso o C2 esteja offline ou retorne política inválida, a política atual em RAM
// permanece intacta garantindo operação contínua do Data Plane.
func (uc *SyncPolicyUseCase) SyncOnce(ctx context.Context) (bool, error) {
	if uc.fetcher == nil || uc.repo == nil {
		return false, nil
	}

	var currentVersion string
	if active := uc.repo.GetActive(); active != nil {
		currentVersion = active.Version
	}

	fetched, changed, err := uc.fetcher.Fetch(ctx, currentVersion)
	if err != nil {
		return false, err
	}
	if !changed || fetched == nil {
		return false, nil
	}

	// Revalida e pré-compila todas as regexes no domínio antes de tocar o cache em RAM.
	validated, err := domain.NewPolicy(
		fetched.Version,
		fetched.Mode,
		fetched.MonitoredDomains,
		fetched.BypassTLSDomains,
		fetched.RegexRules,
	)
	if err != nil {
		return false, err
	}

	if err := uc.repo.Save(validated); err != nil {
		return false, err
	}

	if uc.localStore != nil {
		if err := uc.localStore.SaveLastValid(validated); err != nil {
			// Falha ao persistir em disco não reverte a política já ativa em RAM.
			uc.logger.Warn("failed persisting synced policy locally", "version", validated.Version, "err", err)
		}
	}

	return true, nil
}

// Run executa a sincronização inicial imediata e mantém um loop periódico
// usando time.NewTicker até que ctx seja cancelado (graceful shutdown).
func (uc *SyncPolicyUseCase) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 60 * time.Second
	}

	if changed, err := uc.SyncOnce(ctx); err != nil {
		uc.logger.Warn("initial policy sync failed; keeping cached policy", "err", err)
	} else if changed {
		if active := uc.repo.GetActive(); active != nil {
			uc.logger.Info("policy synchronized from C2", "version", active.Version, "mode", active.Mode)
		}
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop() // Evita vazamento de timer quando a goroutine encerra.

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			changed, err := uc.SyncOnce(ctx)
			if err != nil {
				uc.logger.Warn("background policy sync failed; keeping active policy", "err", err)
				continue
			}
			if changed {
				if active := uc.repo.GetActive(); active != nil {
					uc.logger.Info("policy updated from C2", "version", active.Version, "mode", active.Mode)
				}
			}
		}
	}
}
