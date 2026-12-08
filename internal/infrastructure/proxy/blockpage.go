package proxy

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const blockPageCSP = "default-src 'none'; style-src 'unsafe-inline'"

func wantsHTMLBlockPage(r *http.Request) bool {
	if r == nil {
		return false
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

func renderBlockText(ruleID string) string {
	return fmt.Sprintf("Blocked by Oni DLP policy (rule: %s)\n", ruleID)
}

func renderBlockPageHTML(ruleID, host string) string {
	safeRuleID := html.EscapeString(strings.TrimSpace(ruleID))
	if safeRuleID == "" {
		safeRuleID = "N/A"
	}
	safeHost := html.EscapeString(strings.TrimSpace(host))
	if safeHost == "" {
		safeHost = "unknown"
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ONI // 403 EGRESS DENIED</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #07060b;
      --surface: #0e0c16;
      --surface-deep: #040307;
      --border: #2a2240;
      --border-strong: #433466;
      --text: #ffffff;
      --muted: #9e96b8;
      --purple-light: #c084fc;
      --purple-strong: #8b5cf6;
      --danger: #f87171;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      background-color: var(--bg);
      background-image:
        linear-gradient(to right, rgba(139, 92, 246, 0.045) 1px, transparent 1px),
        linear-gradient(to bottom, rgba(139, 92, 246, 0.045) 1px, transparent 1px);
      background-size: 28px 28px;
      color: var(--text);
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      line-height: 1.55;
    }
    .card {
      width: 100%%;
      max-width: 620px;
      background: var(--surface);
      border: 1px solid var(--border-strong);
      border-top: 3px solid var(--purple-strong);
      border-radius: 4px;
      padding: 24px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.78), 0 0 32px rgba(139, 92, 246, 0.14);
    }
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      padding-bottom: 14px;
      border-bottom: 1px solid var(--border);
    }
    .brand {
      font-size: 13px;
      font-weight: 700;
      letter-spacing: 0.08em;
      color: var(--text);
    }
    .badge {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 3px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.06em;
      background: rgba(248, 113, 113, 0.14);
      border: 1px solid rgba(248, 113, 113, 0.45);
      color: var(--danger);
    }
    h1 {
      margin: 18px 0 8px;
      font-size: 18px;
      line-height: 1.35;
      color: var(--text);
    }
    h1::before {
      content: "> ";
      color: var(--purple-light);
    }
    .lead {
      margin: 0 0 18px;
      font-size: 13px;
      color: var(--muted);
    }
    .telemetry {
      margin: 0;
      padding: 14px 16px;
      background: var(--surface-deep);
      border: 1px solid var(--border);
      border-left: 3px solid var(--purple-strong);
      border-radius: 4px;
      display: grid;
      grid-template-columns: 120px 1fr;
      gap: 8px 12px;
      font-size: 12.5px;
    }
    .telemetry dt {
      color: var(--muted);
      font-weight: 700;
    }
    .telemetry dd {
      margin: 0;
      overflow-wrap: anywhere;
    }
    .status-val {
      color: var(--danger);
      font-weight: 700;
    }
    .rule-val {
      color: var(--purple-light);
      font-weight: 700;
    }
    .host-val {
      color: var(--text);
    }
    .note {
      margin: 18px 0 0;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--muted);
    }
    @media (max-width: 520px) {
      .telemetry {
        grid-template-columns: 1fr;
      }
    }
  </style>
</head>
<body>
  <main class="card" role="main">
    <header class="header">
      <span class="brand">[ ONI // DLP GATEWAY ]</span>
      <span class="badge">HTTP 403 FORBIDDEN</span>
    </header>
    <h1>Transmissão bloqueada pela política de segurança</h1>
    <p class="lead">
      O conteúdo desta requisição correspondeu a uma regra de prevenção contra perda de dados (DLP) e foi bloqueado localmente antes do envio externo.
    </p>
    <dl class="telemetry">
      <dt>STATUS</dt>
      <dd class="status-val">EGRESS_DENIED</dd>
      <dt>RULE_ID</dt>
      <dd class="rule-val">%s</dd>
      <dt>TARGET</dt>
      <dd class="host-val">%s</dd>
    </dl>
    <p class="note">
      Se você acredita que este bloqueio é um falso positivo, entre em contato com o administrador do Control Plane informando o identificador da regra acima.
    </p>
  </main>
</body>
</html>
`, safeRuleID, safeHost)
}

func writeForbiddenResponse(w http.ResponseWriter, r *http.Request, ruleID, host string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if wantsHTMLBlockPage(r) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", blockPageCSP)
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, renderBlockPageHTML(ruleID, host))
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, renderBlockText(ruleID))
}

func writeForbiddenRawResponse(w io.Writer, r *http.Request, ruleID, host string) error {
	if wantsHTMLBlockPage(r) {
		body := renderBlockPageHTML(ruleID, host)
		raw := fmt.Sprintf(
			"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Security-Policy: %s\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s",
			blockPageCSP,
			strconv.Itoa(len(body)),
			body,
		)
		_, err := io.WriteString(w, raw)
		return err
	}

	body := renderBlockText(ruleID)
	raw := fmt.Sprintf(
		"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s",
		strconv.Itoa(len(body)),
		body,
	)
	_, err := io.WriteString(w, raw)
	return err
}
