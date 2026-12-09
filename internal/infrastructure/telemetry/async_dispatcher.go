package telemetry

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/Fet0b/oni/internal/domain"
)

// DispatcherConfig configura a fila de telemetria em dois estágios do agente:
// canal rápido em RAM (Data Plane) -> fila transacional bbolt -> envio ao C2.
type DispatcherConfig struct {
	Outbox         domain.AlertOutbox
	Sink           domain.AlertSink
	BufferSize     int
	BatchSize      int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	PollInterval   time.Duration
	Logger         *slog.Logger
}

// AsyncDispatcher implementa domain.AlertDispatcher sem I/O síncrono de rede ou disco.
type AsyncDispatcher struct {
	ch             chan domain.SecurityAlert
	wakeCh         chan struct{}
	outbox         domain.AlertOutbox
	sink           domain.AlertSink
	batchSize      int
	initialBackoff time.Duration
	maxBackoff     time.Duration
	pollInterval   time.Duration
	logger         *slog.Logger
}

// NewAsyncDispatcher inicializa o despachante em dois estágios.
func NewAsyncDispatcher(cfg DispatcherConfig) *AsyncDispatcher {
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = 256
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 50
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = 1 * time.Second
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 30 * time.Second
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	return &AsyncDispatcher{
		ch:             make(chan domain.SecurityAlert, cfg.BufferSize),
		wakeCh:         make(chan struct{}, 1),
		outbox:         cfg.Outbox,
		sink:           cfg.Sink,
		batchSize:      cfg.BatchSize,
		initialBackoff: cfg.InitialBackoff,
		maxBackoff:     cfg.MaxBackoff,
		pollInterval:   cfg.PollInterval,
		logger:         cfg.Logger,
	}
}

// Enqueue coloca o alerta no canal em memória de forma estritamente não-bloqueante.
// O Data Plane chama este método e segue imediatamente sem tocar disco ou rede.
func (d *AsyncDispatcher) Enqueue(alert domain.SecurityAlert) bool {
	select {
	case d.ch <- alert:
		return true
	default:
		d.logger.Warn("in-memory alert buffer full; dropping event to protect data plane", "alert_id", alert.ID)
		return false
	}
}

// Run inicia as duas goroutines de fundo (ingestor para bbolt e sender FIFO para o C2)
// e bloqueia até o encerramento gracioso de ambas quando ctx for cancelado.
func (d *AsyncDispatcher) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(2)

	// Goroutine 1 (Ingestor): drena o canal em RAM para o bbolt.
	go func() {
		defer wg.Done()
		d.runIngestor(ctx)
	}()

	// Goroutine 2 (Sender): drena o bbolt em ordem FIFO para o C2 e deleta após 202.
	go func() {
		defer wg.Done()
		d.runSender(ctx)
	}()

	wg.Wait()
}

func (d *AsyncDispatcher) runIngestor(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			// No encerramento, persiste em bbolt tudo que já estava no buffer de RAM.
			for {
				select {
				case alert := <-d.ch:
					d.persistAlert(alert)
				default:
					return
				}
			}
		case alert := <-d.ch:
			d.persistAlert(alert)
		}
	}
}

func (d *AsyncDispatcher) persistAlert(alert domain.SecurityAlert) {
	// Registra telemetria local estritamente mascarada (nunca RawSecret nem SanitizedContext)
	// para permitir auditoria operacional no arquivo --log-file mesmo com C2 habilitado.
	d.logger.Info("dlp_alert",
		"alert_id", alert.ID,
		"action", alert.Action,
		"username", alert.Username,
		"hostname", alert.Hostname,
		"url", alert.URL,
		"rule_ids", alert.RuleIDs,
		"masked_snippet", alert.MaskedSnippet,
		"policy_version", alert.PolicyVersion,
	)
	if d.outbox == nil {
		return
	}
	if err := d.outbox.Append(alert); err != nil {
		d.logger.Error("failed appending alert to local bbolt outbox", "alert_id", alert.ID, "err", err)
		return
	}
	// Notifica o sender sem bloquear caso já exista um sinal pendente.
	select {
	case d.wakeCh <- struct{}{}:
	default:
	}
}

func (d *AsyncDispatcher) runSender(ctx context.Context) {
	if d.outbox == nil || d.sink == nil {
		<-ctx.Done()
		return
	}

	backoff := d.initialBackoff
	ticker := time.NewTicker(d.pollInterval)
	defer ticker.Stop()

	for {
		hadFailure := d.flushOnce(ctx)
		if ctx.Err() != nil {
			return
		}

		if hadFailure {
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			if backoff > d.maxBackoff {
				backoff = d.maxBackoff
			}
			continue
		}

		backoff = d.initialBackoff
		select {
		case <-ctx.Done():
			return
		case <-d.wakeCh:
		case <-ticker.C:
		}
	}
}

func (d *AsyncDispatcher) flushOnce(ctx context.Context) bool {
	for {
		if ctx.Err() != nil {
			return false
		}
		items, err := d.outbox.PeekBatch(d.batchSize)
		if err != nil {
			d.logger.Error("failed peeking bbolt outbox batch", "err", err)
			return true
		}
		if len(items) == 0 {
			return false
		}

		for _, item := range items {
			if ctx.Err() != nil {
				return false
			}
			sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := d.sink.Send(sendCtx, item.Alert)
			cancel()
			if err != nil {
				d.logger.Warn("C2 unavailable; retaining alert in bbolt outbox", "alert_id", item.Alert.ID, "err", err)
				return true
			}
			// Somente após HTTP 202 Accepted (err == nil) executamos DELETE no bbolt.
			if ackErr := d.outbox.Acknowledge(item.Seq); ackErr != nil {
				d.logger.Error("failed deleting acknowledged alert from bbolt", "seq", item.Seq, "err", ackErr)
				return true
			}
		}
	}
}
