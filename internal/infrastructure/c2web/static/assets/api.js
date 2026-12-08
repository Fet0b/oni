// Cliente HTTP puro para a API REST existente do Plano de Controle (C2).
// Consome exclusivamente /healthz, /api/v1/policy e /api/v1/alerts sem
// depender de bibliotecas externas.

function authHeaders(token, extra = {}) {
  return {
    ...extra,
    Authorization: `Bearer ${token}`,
  };
}

async function parseErrorMessage(response, fallback) {
  try {
    const data = await response.json();
    if (data && typeof data.error === "string" && data.error.trim() !== "") {
      return data.error.trim();
    }
  } catch {
    // Resposta não-JSON: mantém fallback amigável.
  }
  return fallback;
}

function normalizeETag(raw) {
  if (!raw) return "";
  return raw.trim().replace(/^W\//i, "").replace(/^"|"$/g, "");
}

/**
 * Consulta a saúde pública do C2 (GET /healthz).
 */
export async function fetchHealth() {
  const response = await fetch("/healthz", {
    method: "GET",
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }
  return response.json();
}

/**
 * Valida a credencial administrativa contra uma operação restrita a Admin
 * (GET /api/v1/alerts?limit=1). Diferencia 401 (inválida) de 403 (token de agente).
 */
export async function validateAdminToken(token) {
  const response = await fetch("/api/v1/alerts?limit=1", {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });

  if (response.ok) {
    return { ok: true, status: response.status, message: "" };
  }

  const serverMsg = await parseErrorMessage(response, "");
  if (response.status === 401) {
    return {
      ok: false,
      status: 401,
      message: "Credencial administrativa inválida ou ausente.",
    };
  }
  if (response.status === 403) {
    return {
      ok: false,
      status: 403,
      message:
        "Token de agente não possui permissão administrativa no Control Plane. Informe o C2_ADMIN_TOKEN.",
    };
  }
  return {
    ok: false,
    status: response.status,
    message: serverMsg || `Falha inesperada do servidor (HTTP ${response.status}).`,
  };
}

/**
 * Obtém a política ativa do cache em memória do C2 (GET /api/v1/policy).
 * Quando ifNoneMatch é informado, retorna { notModified: true } em 304.
 */
export async function fetchPolicy(token, ifNoneMatch = "") {
  const extraHeaders = {};
  if (ifNoneMatch) {
    extraHeaders["If-None-Match"] = `"${ifNoneMatch}"`;
  }

  const response = await fetch("/api/v1/policy", {
    method: "GET",
    headers: authHeaders(token, extraHeaders),
    cache: "no-store",
  });

  if (response.status === 304) {
    return {
      notModified: true,
      etag: ifNoneMatch,
      policy: null,
    };
  }

  if (response.status === 401 || response.status === 403) {
    const err = new Error(
      await parseErrorMessage(response, "Sessão administrativa recusada pelo servidor.")
    );
    err.status = response.status;
    throw err;
  }

  if (!response.ok) {
    const err = new Error(
      await parseErrorMessage(response, `Falha ao carregar política (HTTP ${response.status}).`)
    );
    err.status = response.status;
    throw err;
  }

  const policy = await response.json();
  const etag = normalizeETag(response.headers.get("ETag")) || policy.version || "";
  return {
    notModified: false,
    etag,
    policy,
  };
}

/**
 * Publica atomicamente uma nova política completa no C2 (PUT /api/v1/policy).
 */
export async function publishPolicy(token, policy) {
  const response = await fetch("/api/v1/policy", {
    method: "PUT",
    headers: authHeaders(token, { "Content-Type": "application/json" }),
    body: JSON.stringify(policy),
    cache: "no-store",
  });

  if (response.status === 401 || response.status === 403) {
    const err = new Error(
      await parseErrorMessage(response, "Sessão administrativa recusada pelo servidor.")
    );
    err.status = response.status;
    throw err;
  }

  if (!response.ok) {
    const err = new Error(
      await parseErrorMessage(response, `Política rejeitada pelo Control Plane (HTTP ${response.status}).`)
    );
    err.status = response.status;
    throw err;
  }

  const updated = await response.json();
  const etag = normalizeETag(response.headers.get("ETag")) || updated.version || "";
  return { policy: updated, etag };
}

/**
 * Consulta alertas centralizados no PostgreSQL com os filtros nativos da API
 * (GET /api/v1/alerts).
 */
export async function fetchAlerts(token, filters = {}) {
  const params = new URLSearchParams();
  if (filters.limit !== undefined && filters.limit !== null && String(filters.limit).trim() !== "") {
    params.set("limit", String(filters.limit).trim());
  }
  if (filters.hostname && filters.hostname.trim() !== "") {
    params.set("hostname", filters.hostname.trim());
  }
  if (filters.username && filters.username.trim() !== "") {
    params.set("username", filters.username.trim());
  }
  if (filters.action && filters.action.trim() !== "") {
    params.set("action", filters.action.trim());
  }

  const qs = params.toString();
  const url = qs ? `/api/v1/alerts?${qs}` : "/api/v1/alerts";

  const response = await fetch(url, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });

  if (response.status === 401 || response.status === 403) {
    const err = new Error(
      await parseErrorMessage(response, "Sessão administrativa recusada pelo servidor.")
    );
    err.status = response.status;
    throw err;
  }

  if (!response.ok) {
    const err = new Error(
      await parseErrorMessage(response, `Falha ao consultar alertas (HTTP ${response.status}).`)
    );
    err.status = response.status;
    throw err;
  }

  const items = await response.json();
  return Array.isArray(items) ? items : [];
}

/**
 * Carrega sob demanda os detalhes do alerta (incluindo sanitized_context) sem trafegar raw_secret
 * (GET /api/v1/alerts/{id}).
 */
export async function getAlertDetail(token, alertId) {
  const id = encodeURIComponent(String(alertId || "").trim());
  const response = await fetch(`/api/v1/alerts/${id}`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });

  if (response.status === 401 || response.status === 403) {
    const err = new Error(
      await parseErrorMessage(response, "Sessão administrativa recusada pelo servidor.")
    );
    err.status = response.status;
    throw err;
  }

  if (!response.ok) {
    const err = new Error(
      await parseErrorMessage(response, `Falha ao carregar contexto do alerta (HTTP ${response.status}).`)
    );
    err.status = response.status;
    throw err;
  }

  return response.json();
}

/**
 * Revela sob demanda o segredo em texto claro de um alerta (POST /api/v1/alerts/{id}/reveal),
 * gerando obrigatoriamente um registro em audit_logs no Control Plane.
 */
export async function revealAlertSecret(token, alertId) {
  const id = encodeURIComponent(String(alertId || "").trim());
  const response = await fetch(`/api/v1/alerts/${id}/reveal`, {
    method: "POST",
    headers: authHeaders(token),
    cache: "no-store",
  });

  if (response.status === 401 || response.status === 403) {
    const err = new Error(
      await parseErrorMessage(response, "Sessão administrativa recusada pelo servidor.")
    );
    err.status = response.status;
    throw err;
  }

  if (!response.ok) {
    const err = new Error(
      await parseErrorMessage(response, `Falha ao revelar credencial (HTTP ${response.status}).`)
    );
    err.status = response.status;
    throw err;
  }

  return response.json();
}

/**
 * Exporta alertas completos (incluindo raw_secret) via GET /api/v1/alerts/export,
 * registrando o evento export_alerts em audit_logs no Control Plane.
 */
export async function exportAlerts(token, filters = {}, format = "json") {
  const params = new URLSearchParams();
  if (filters.limit !== undefined && filters.limit !== null && String(filters.limit).trim() !== "") {
    params.set("limit", String(filters.limit).trim());
  }
  if (filters.hostname && filters.hostname.trim() !== "") {
    params.set("hostname", filters.hostname.trim());
  }
  if (filters.username && filters.username.trim() !== "") {
    params.set("username", filters.username.trim());
  }
  if (filters.action && filters.action.trim() !== "") {
    params.set("action", filters.action.trim());
  }
  params.set("format", format === "csv" ? "csv" : "json");

  const response = await fetch(`/api/v1/alerts/export?${params.toString()}`, {
    method: "GET",
    headers: authHeaders(token),
    cache: "no-store",
  });

  if (response.status === 401 || response.status === 403) {
    const err = new Error(
      await parseErrorMessage(response, "Sessão administrativa recusada pelo servidor.")
    );
    err.status = response.status;
    throw err;
  }

  if (!response.ok) {
    const err = new Error(
      await parseErrorMessage(response, `Falha ao exportar alertas (HTTP ${response.status}).`)
    );
    err.status = response.status;
    throw err;
  }

  const items = await response.json();
  return Array.isArray(items) ? items : [];
}
