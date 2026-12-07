// Package telemetry implementa a comunicação assíncrona do agente com o
// Plano de Controle (C2) e a fila persistente store-and-forward.
package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Fet0b/anjo/internal/domain"
	"github.com/Fet0b/anjo/internal/infrastructure/storage"
)

// C2Client implementa domain.PolicyFetcher e domain.AlertSink falando com a API REST do C2.
type C2Client struct {
	baseURL    string
	agentToken string
	httpClient *http.Client
}

// NewC2Client cria um cliente HTTP dedicado ao Control Plane.
// Define Transport.Proxy = nil explicitamente para garantir que o próprio agente
// nunca redirecione chamadas do C2 através de seu proxy local.
func NewC2Client(baseURL, agentToken string, timeout time.Duration) *C2Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &C2Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		agentToken: agentToken,
		httpClient: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy: nil,
			},
		},
	}
}

// Fetch consulta GET /api/v1/policy enviando If-None-Match para aproveitar cache 304 no C2.
func (c *C2Client) Fetch(ctx context.Context, currentVersion string) (*domain.Policy, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/policy", nil)
	if err != nil {
		return nil, false, err
	}
	if c.agentToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.agentToken)
	}
	if currentVersion != "" {
		req.Header.Set("If-None-Match", `"`+currentVersion+`"`)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("c2 GET /api/v1/policy unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, false, fmt.Errorf("read c2 policy response: %w", err)
	}
	policy, err := storage.ParsePolicyJSON(body)
	if err != nil {
		return nil, false, fmt.Errorf("parse c2 policy: %w", err)
	}
	return policy, true, nil
}

// Send envia um SecurityAlert via POST /api/v1/alerts esperando HTTP 202 Accepted.
// Somente um retorno nil (202) autoriza o AsyncDispatcher a deletar o alerta do bbolt.
func (c *C2Client) Send(ctx context.Context, alert domain.SecurityAlert) error {
	payload, err := json.Marshal(alert)
	if err != nil {
		return fmt.Errorf("marshal alert: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/alerts", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.agentToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.agentToken)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))

	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("c2 POST /api/v1/alerts returned status %d (expected 202)", resp.StatusCode)
	}
	return nil
}
