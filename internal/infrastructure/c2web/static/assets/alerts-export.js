// Busca textual local e exportação segura (CSV anti-formula-injection e JSON)
// sobre os alertas carregados da API do C2.

const FORMULA_LEADING_CHARS = new Set(["=", "+", "-", "@", "\t", "\r", "\n"]);

/**
 * Filtra localmente os alertas já retornados pelo servidor sem perder
 * os filtros aplicados na consulta da API.
 */
export function filterAlertsLocally(alerts, rawQuery) {
  const list = Array.isArray(alerts) ? alerts : [];
  const q = String(rawQuery || "").trim().toLowerCase();
  if (!q) {
    return list;
  }

  return list.filter((item) => {
    const ruleText = Array.isArray(item.rule_ids) ? item.rule_ids.join(" ") : "";
    const fields = [
      item.id,
      item.username,
      item.hostname,
      item.url,
      item.policy_version,
      item.action,
      item.masked_snippet,
      ruleText,
    ];
    return fields.some((val) => String(val || "").toLowerCase().includes(q));
  });
}

/**
 * Neutraliza valores que iniciam com caracteres interpretados como fórmula por
 * planilhas (Excel/LibreOffice/Sheets) e aplica escape RFC 4180.
 */
export function sanitizeCSVCell(value) {
  let str = String(value === undefined || value === null ? "" : value);
  const trimmed = str.trimStart();
  if (
    (str.length > 0 && FORMULA_LEADING_CHARS.has(str[0])) ||
    (trimmed.length > 0 && FORMULA_LEADING_CHARS.has(trimmed[0]))
  ) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  return `"${escaped}"`;
}

/**
 * Serializa os alertas para CSV seguro incluindo raw_secret, sanitized_context e
 * context_truncated, neutralizando formula injection via sanitizeCSVCell.
 */
export function alertsToCSV(alerts) {
  const headers = [
    "id",
    "timestamp",
    "action",
    "username",
    "hostname",
    "policy_version",
    "rule_ids",
    "url",
    "masked_snippet",
    "raw_secret",
    "sanitized_context",
    "context_truncated",
  ];
  const lines = [headers.join(",")];

  for (const alert of alerts || []) {
    const row = [
      sanitizeCSVCell(alert.id),
      sanitizeCSVCell(alert.timestamp),
      sanitizeCSVCell(alert.action),
      sanitizeCSVCell(alert.username),
      sanitizeCSVCell(alert.hostname),
      sanitizeCSVCell(alert.policy_version),
      sanitizeCSVCell(Array.isArray(alert.rule_ids) ? alert.rule_ids.join("|") : ""),
      sanitizeCSVCell(alert.url),
      sanitizeCSVCell(alert.masked_snippet),
      sanitizeCSVCell(alert.raw_secret || ""),
      sanitizeCSVCell(alert.sanitized_context || ""),
      sanitizeCSVCell(alert.context_truncated ? "true" : "false"),
    ];
    lines.push(row.join(","));
  }

  return `${lines.join("\r\n")}\r\n`;
}

/**
 * Serializa os alertas para JSON formatado preservando raw_secret, sanitized_context
 * e context_truncated (com defaults seguros para eventos legados).
 */
export function alertsToJSON(alerts) {
  const normalized = (alerts || []).map((alert) => ({
    ...alert,
    raw_secret: typeof alert.raw_secret === "string" ? alert.raw_secret : "",
    sanitized_context: typeof alert.sanitized_context === "string" ? alert.sanitized_context : "",
    context_truncated: Boolean(alert.context_truncated),
  }));
  return `${JSON.stringify(normalized, null, 2)}\n`;
}
