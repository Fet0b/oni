import {
  fetchHealth,
  validateAdminToken,
  fetchPolicy,
  publishPolicy,
  fetchAlerts,
} from "/assets/api.js";
import {
  filterAlertsLocally,
  alertsToCSV,
  alertsToJSON,
} from "/assets/alerts-export.js";
import {
  normalizeDomainPattern,
  normalizePolicyShape,
  findDomainOverlaps,
  simulatePolicy,
  suggestNextVersion,
  diffPolicies,
  validatePolicyStructure,
} from "/assets/policy-logic.js";

const SESSION_KEY = "anjo_c2_admin_token";

const state = {
  token: "",
  activeTab: "overview",
  health: { status: "offline", policy_version: "", checkedAt: null },
  alerts: [],
  alertsFilters: { hostname: "", username: "", action: "", limit: 50 },
  localSearch: "",
  autoRefreshTimer: null,
  activePolicy: null,
  loadedVersion: "",
  draftPolicy: null,
  editingRuleId: null,
  versionManuallyEdited: false,
  conflictVersion: null,
};

// --- Utilitários DOM seguros (zero innerHTML / anti-XSS) ---

function $(id) {
  return document.getElementById(id);
}

function el(tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null && text !== "") {
    node.textContent = String(text);
  }
  return node;
}

function setBanner(element, kind, message) {
  if (!element) return;
  element.className = "alert-banner";
  if (!message) {
    element.classList.add("hidden");
    element.textContent = "";
    return;
  }
  element.classList.add(`alert-${kind}`);
  element.textContent = message;
}

function formatDateTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString("pt-BR");
}

function actionBadge(action) {
  if (action === "block") {
    return el("span", "badge badge-danger", "block");
  }
  if (action === "alert_only") {
    return el("span", "badge badge-warn", "alert_only");
  }
  return el("span", "badge badge-neutral", String(action || "—"));
}

// --- Saúde & Sessão (US1) ---

async function refreshHealth() {
  const loginBadge = $("login-health-badge");
  const loginVer = $("login-health-version");
  const topBadge = $("top-health-badge");
  const topVer = $("top-policy-version");

  try {
    const data = await fetchHealth();
    state.health = {
      status: data.status || "ok",
      policy_version: data.policy_version || "",
      checkedAt: new Date(),
    };

    const verLabel = state.health.policy_version ? `v: ${state.health.policy_version}` : "";
    if (loginBadge) {
      loginBadge.className = "badge badge-ok";
      loginBadge.textContent = "Operacional";
    }
    if (loginVer) loginVer.textContent = verLabel;

    if (topBadge) {
      topBadge.className = "badge badge-ok";
      topBadge.textContent = "Control Plane: ok";
    }
    if (topVer) topVer.textContent = verLabel;
  } catch {
    state.health = { status: "offline", policy_version: "", checkedAt: new Date() };
    if (loginBadge) {
      loginBadge.className = "badge badge-danger";
      loginBadge.textContent = "Offline / Inacessível";
    }
    if (loginVer) loginVer.textContent = "";
    if (topBadge) {
      topBadge.className = "badge badge-danger";
      topBadge.textContent = "Control Plane: offline";
    }
    if (topVer) topVer.textContent = "";
  }

  renderOverviewHealth();
}

function enterWorkspace(token) {
  state.token = token;
  window.sessionStorage.setItem(SESSION_KEY, token);
  $("login-view").classList.add("hidden");
  $("workspace-view").classList.remove("hidden");
  setBanner($("login-error"), "danger", "");
  setBanner($("global-banner"), "info", "");
}

function logout(reason = "") {
  stopAutoRefresh();
  window.sessionStorage.removeItem(SESSION_KEY);
  state.token = "";
  state.alerts = [];
  state.activePolicy = null;
  state.draftPolicy = null;
  state.loadedVersion = "";
  state.editingRuleId = null;
  state.versionManuallyEdited = false;

  $("admin-token-input").value = "";
  $("alerts-tbody").replaceChildren();
  $("overview-alerts-tbody").replaceChildren();
  closeAlertModal();
  closePublishModal();

  $("workspace-view").classList.add("hidden");
  $("login-view").classList.remove("hidden");
  setBanner($("login-error"), "danger", reason);
  refreshHealth();
}

function handleAuthErrorIfApplicable(err) {
  if (err && (err.status === 401 || err.status === 403)) {
    const msg =
      err.status === 403
        ? "Credencial sem permissão administrativa no Control Plane. Informe o C2_ADMIN_TOKEN."
        : "Sessão expirada ou credencial administrativa recusada pelo Control Plane. Autentique-se novamente.";
    logout(msg);
    return true;
  }
  return false;
}

async function handleLoginSubmit(event) {
  event.preventDefault();
  const input = $("admin-token-input");
  const submitBtn = $("login-submit-btn");
  const token = input.value.trim();

  if (!token) {
    setBanner($("login-error"), "danger", "Informe a credencial administrativa do Control Plane.");
    return;
  }

  submitBtn.disabled = true;
  setBanner($("login-error"), "danger", "");

  try {
    const res = await validateAdminToken(token);
    if (!res.ok) {
      setBanner($("login-error"), "danger", res.message);
      return;
    }
    enterWorkspace(token);
    await loadAllInitialData();
  } catch {
    setBanner(
      $("login-error"),
      "danger",
      "Não foi possível comunicar com o Control Plane. Verifique se o serviço está ativo."
    );
  } finally {
    submitBtn.disabled = false;
  }
}

async function loadAllInitialData() {
  await refreshHealth();
  await Promise.all([loadPolicyFromServer({ keepDraftIfDirty: false }), loadAlertsFromServer()]);
  renderOverview();
}

// --- Navegação por Abas ---

function switchTab(tabName) {
  state.activeTab = tabName;
  const tabs = document.querySelectorAll(".nav-tab");
  for (const btn of tabs) {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  }
  for (const name of ["overview", "alerts", "policy"]) {
    const panel = $(`view-${name}`);
    if (panel) {
      panel.classList.toggle("hidden", name !== tabName);
    }
  }
}

// --- Visão Geral (US1) ---

function renderOverviewHealth() {
  const statusEl = $("kpi-c2-status");
  const checkedEl = $("kpi-c2-checked");
  if (!statusEl || !checkedEl) return;

  if (state.health.status === "ok") {
    statusEl.textContent = "Operacional";
    statusEl.className = "kpi-value";
  } else {
    statusEl.textContent = "Offline";
    statusEl.className = "kpi-value";
  }
  checkedEl.textContent = state.health.checkedAt
    ? `Verificado às ${state.health.checkedAt.toLocaleTimeString("pt-BR")}`
    : "Aguardando verificação";
}

function renderOverview() {
  renderOverviewHealth();

  const pol = state.activePolicy;
  if (pol) {
    $("kpi-policy-version").textContent = pol.version || "—";
    $("kpi-policy-mode").textContent = `Modo global: ${pol.mode}`;
    const monCount = pol.monitored_domains.length;
    const bypCount = pol.bypass_tls_domains.length;
    $("kpi-domains-total").textContent = `${monCount + bypCount}`;
    $("kpi-domains-breakdown").textContent =
      monCount === 0
        ? `Monitorados: todos (lista vazia) | Bypass: ${bypCount}`
        : `Monitorados: ${monCount} | Bypass TLS: ${bypCount}`;

    const blockRules = pol.regex_rules.filter((r) => r.action === "block").length;
    const alertRules = pol.regex_rules.filter((r) => r.action === "alert_only").length;
    $("kpi-rules-total").textContent = String(pol.regex_rules.length);
    $("kpi-rules-breakdown").textContent = `${blockRules} block | ${alertRules} alert_only`;
  }

  const totalAlerts = state.alerts.length;
  const blockAlerts = state.alerts.filter((a) => a.action === "block").length;
  const auditAlerts = state.alerts.filter((a) => a.action === "alert_only").length;
  $("kpi-alerts-total").textContent = String(totalAlerts);
  $("kpi-alerts-breakdown").textContent = `${blockAlerts} block | ${auditAlerts} alert_only`;

  const tbody = $("overview-alerts-tbody");
  const empty = $("overview-alerts-empty");
  const preview = state.alerts.slice(0, 5);
  tbody.replaceChildren();

  if (preview.length === 0) {
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  for (const item of preview) {
    const tr = document.createElement("tr");
    tr.appendChild(el("td", "", formatDateTime(item.timestamp)));
    const tdAct = document.createElement("td");
    tdAct.appendChild(actionBadge(item.action));
    tr.appendChild(tdAct);
    tr.appendChild(el("td", "mono", item.username));
    tr.appendChild(el("td", "mono", item.hostname));
    tr.appendChild(el("td", "mono", (item.rule_ids || []).join(", ")));
    tr.appendChild(el("td", "mono", item.masked_snippet));
    tbody.appendChild(tr);
  }
}

// --- Alertas (US2) ---

async function loadAlertsFromServer() {
  const errBanner = $("alerts-error-banner");
  setBanner(errBanner, "danger", "");

  const limitVal = Number.parseInt($("filter-limit").value, 10);
  if (Number.isNaN(limitVal) || limitVal < 1 || limitVal > 500) {
    setBanner(errBanner, "danger", "O limite de alertas deve estar entre 1 e 500.");
    return;
  }

  state.alertsFilters = {
    hostname: $("filter-hostname").value.trim(),
    username: $("filter-username").value.trim(),
    action: $("filter-action").value,
    limit: limitVal,
  };

  try {
    const items = await fetchAlerts(state.token, state.alertsFilters);
    state.alerts = items;
    renderAlertsTable();
    renderOverview();
  } catch (err) {
    if (handleAuthErrorIfApplicable(err)) return;
    setBanner(
      errBanner,
      "danger",
      err.message || "Não foi possível consultar os alertas no Control Plane."
    );
  }
}

function renderAlertsTable() {
  const visible = filterAlertsLocally(state.alerts, state.localSearch);
  const tbody = $("alerts-tbody");
  const emptyBox = $("alerts-empty-state");
  const countLabel = $("alerts-count-label");

  countLabel.textContent =
    visible.length === state.alerts.length
      ? `${visible.length} alerta(s)`
      : `${visible.length} de ${state.alerts.length} alerta(s)`;

  tbody.replaceChildren();

  if (visible.length === 0) {
    emptyBox.classList.remove("hidden");
    const hasFilter =
      state.localSearch.trim() !== "" ||
      state.alertsFilters.hostname !== "" ||
      state.alertsFilters.username !== "" ||
      state.alertsFilters.action !== "";
    emptyBox.textContent = hasFilter
      ? "Nenhum alerta corresponde aos filtros aplicados. Limpe os filtros ou ajuste a busca."
      : "Nenhum alerta de segurança registrado no Control Plane até o momento.";
    return;
  }

  emptyBox.classList.add("hidden");

  for (const item of visible) {
    const tr = document.createElement("tr");
    tr.appendChild(el("td", "", formatDateTime(item.timestamp)));

    const tdAction = document.createElement("td");
    tdAction.appendChild(actionBadge(item.action));
    tr.appendChild(tdAction);

    tr.appendChild(el("td", "mono", item.username));
    tr.appendChild(el("td", "mono", item.hostname));

    const tdUrl = el("td", "mono cell-truncate", item.url);
    tdUrl.title = item.url || "";
    tr.appendChild(tdUrl);

    tr.appendChild(el("td", "mono", (item.rule_ids || []).join(", ")));
    tr.appendChild(el("td", "mono", item.policy_version));
    tr.appendChild(el("td", "mono", item.masked_snippet));

    const tdBtn = document.createElement("td");
    const detailBtn = el("button", "btn btn-ghost btn-sm", "Detalhes");
    detailBtn.type = "button";
    detailBtn.addEventListener("click", () => openAlertModal(item));
    tdBtn.appendChild(detailBtn);
    tr.appendChild(tdBtn);

    tbody.appendChild(tr);
  }
}

function openAlertModal(alert) {
  const body = $("alert-modal-body");
  body.replaceChildren();

  const rows = [
    ["ID do Evento", alert.id],
    ["Data / Hora", formatDateTime(alert.timestamp)],
    ["Timestamp UTC", alert.timestamp],
    ["Ação Aplicada", alert.action],
    ["Usuário", alert.username],
    ["Estação (Hostname)", alert.hostname],
    ["Versão da Política", alert.policy_version],
    ["Regras Acionadas", (alert.rule_ids || []).join(", ")],
    ["URL de Destino", alert.url],
    ["Trecho Mascarado", alert.masked_snippet],
  ];

  for (const [label, value] of rows) {
    const dt = el("dt", "", label);
    const dd = el("dd", "mono", value || "—");
    body.appendChild(dt);
    body.appendChild(dd);
  }

  $("alert-modal").classList.remove("hidden");
}

function closeAlertModal() {
  $("alert-modal").classList.add("hidden");
}

function triggerDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

function stopAutoRefresh() {
  if (state.autoRefreshTimer !== null) {
    window.clearInterval(state.autoRefreshTimer);
    state.autoRefreshTimer = null;
  }
}

function syncAutoRefresh() {
  stopAutoRefresh();
  const enabled = $("alerts-autorefresh-toggle").checked;
  if (!enabled || !state.token) return;

  const seconds = Number.parseInt($("alerts-autorefresh-interval").value, 10) || 30;
  state.autoRefreshTimer = window.setInterval(() => {
    if (state.token) {
      loadAlertsFromServer();
    }
  }, seconds * 1000);
}

// --- Gestão de Política (US3 & US4) ---

async function loadPolicyFromServer({ keepDraftIfDirty = false } = {}) {
  const feedback = $("policy-feedback-banner");
  setBanner(feedback, "info", "");

  try {
    const res = await fetchPolicy(state.token);
    if (!res.policy) return;

    const normalized = normalizePolicyShape(res.policy);
    state.activePolicy = normalized;
    state.loadedVersion = normalized.version;

    const currentlyDirty =
      keepDraftIfDirty && state.draftPolicy && diffPolicies(state.activePolicy, state.draftPolicy).hasChanges;

    if (!currentlyDirty) {
      state.draftPolicy = normalizePolicyShape(normalized);
      state.editingRuleId = null;
      state.versionManuallyEdited = false;
    }

    renderPolicyEditor();
    renderOverview();
  } catch (err) {
    if (handleAuthErrorIfApplicable(err)) return;
    setBanner(feedback, "danger", err.message || "Falha ao carregar a política ativa do Control Plane.");
  }
}

function maybeAutoSuggestVersion() {
  if (!state.activePolicy || !state.draftPolicy) return;
  const diff = diffPolicies(state.activePolicy, state.draftPolicy);
  if (
    diff.hasChanges &&
    !state.versionManuallyEdited &&
    state.draftPolicy.version === state.activePolicy.version
  ) {
    state.draftPolicy.version = suggestNextVersion(state.activePolicy.version);
  }
}

function markDraftMutated({ autoVersion = true } = {}) {
  if (autoVersion) {
    maybeAutoSuggestVersion();
  }
  renderPolicyEditor();
}

function renderPolicyEditor() {
  const draft = state.draftPolicy;
  const active = state.activePolicy;
  if (!draft || !active) return;

  const diff = diffPolicies(active, draft);

  // Status dirty
  const dirtyBadge = $("policy-dirty-badge");
  const discardBtn = $("policy-discard-btn");
  if (diff.hasChanges) {
    dirtyBadge.className = "badge badge-warn";
    dirtyBadge.textContent = "Alterações não publicadas";
    discardBtn.disabled = false;
  } else {
    dirtyBadge.className = "badge badge-ok";
    dirtyBadge.textContent = "Sincronizada com Control Plane";
    discardBtn.disabled = true;
  }

  $("policy-version-input").value = draft.version;
  $("policy-mode-select").value = draft.mode;

  // Aviso de modo alert_only
  $("policy-mode-warning").classList.toggle("hidden", draft.mode !== "alert_only");

  // Sobreposição bypass vs monitored
  const overlaps = findDomainOverlaps(draft);
  const overlapBanner = $("policy-overlap-warning");
  if (overlaps.length > 0) {
    overlapBanner.classList.remove("hidden");
    overlapBanner.textContent = `Sobreposição detectada (${overlaps.join(", ")}): entradas em bypass_tls_domains sempre têm precedência máxima sobre monitored_domains.`;
  } else {
    overlapBanner.classList.add("hidden");
    overlapBanner.textContent = "";
  }

  renderDomainChips("bypass-domains-list", "bypass-empty", draft.bypass_tls_domains, (domain) => {
    state.draftPolicy.bypass_tls_domains = state.draftPolicy.bypass_tls_domains.filter(
      (d) => d !== domain
    );
    markDraftMutated();
  });

  renderDomainChips("monitored-domains-list", "monitored-empty", draft.monitored_domains, (domain) => {
    state.draftPolicy.monitored_domains = state.draftPolicy.monitored_domains.filter(
      (d) => d !== domain
    );
    markDraftMutated();
  });

  const scopeBadge = $("monitored-scope-badge");
  if (draft.monitored_domains.length === 0) {
    scopeBadge.className = "badge badge-info";
    scopeBadge.textContent = "Todos (exceto bypass)";
  } else {
    scopeBadge.className = "badge badge-neutral";
    scopeBadge.textContent = `${draft.monitored_domains.length} domínio(s)`;
  }

  renderRulesTable();

  // Mantém JSON avançado sincronizado com o editor visual
  $("policy-json-textarea").value = JSON.stringify(draft, null, 2);
}

function renderDomainChips(listId, emptyId, items, onRemove) {
  const ul = $(listId);
  const empty = $(emptyId);
  ul.replaceChildren();

  if (!items || items.length === 0) {
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  for (const dom of items) {
    const li = el("li", "chip");
    li.appendChild(el("span", "", dom));
    const rmBtn = el("button", "", "×");
    rmBtn.type = "button";
    rmBtn.title = `Remover ${dom}`;
    rmBtn.setAttribute("aria-label", `Remover ${dom}`);
    rmBtn.addEventListener("click", () => onRemove(dom));
    li.appendChild(rmBtn);
    ul.appendChild(li);
  }
}

function renderRulesTable() {
  const rules = state.draftPolicy ? state.draftPolicy.regex_rules : [];
  const tbody = $("rules-tbody");
  const empty = $("rules-empty");
  $("rules-count-badge").textContent = `${rules.length} regra(s)`;
  tbody.replaceChildren();

  if (rules.length === 0) {
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  for (const rule of rules) {
    const tr = document.createElement("tr");
    tr.appendChild(el("td", "mono", rule.id));
    tr.appendChild(el("td", "mono", rule.pattern));

    const tdAct = document.createElement("td");
    tdAct.appendChild(actionBadge(rule.action));
    tr.appendChild(tdAct);

    const tdOps = el("td", "actions-row");
    const editBtn = el("button", "btn btn-ghost btn-sm", "Editar");
    editBtn.type = "button";
    editBtn.addEventListener("click", () => startEditingRule(rule));

    const delBtn = el("button", "btn btn-danger-ghost btn-sm", "Remover");
    delBtn.type = "button";
    delBtn.addEventListener("click", () => {
      state.draftPolicy.regex_rules = state.draftPolicy.regex_rules.filter((r) => r.id !== rule.id);
      if (state.editingRuleId === rule.id) {
        resetRuleForm();
      }
      markDraftMutated();
    });

    tdOps.appendChild(editBtn);
    tdOps.appendChild(delBtn);
    tr.appendChild(tdOps);
    tbody.appendChild(tr);
  }
}

function startEditingRule(rule) {
  state.editingRuleId = rule.id;
  $("rule-id-input").value = rule.id;
  $("rule-pattern-input").value = rule.pattern;
  $("rule-action-select").value = rule.action;
  $("rule-save-btn").textContent = "Salvar Regra";
  $("rule-cancel-edit-btn").classList.remove("hidden");
  setBanner($("rule-form-error"), "danger", "");
}

function resetRuleForm() {
  state.editingRuleId = null;
  $("rule-id-input").value = "";
  $("rule-pattern-input").value = "";
  $("rule-action-select").value = "block";
  $("rule-save-btn").textContent = "Adicionar Regra";
  $("rule-cancel-edit-btn").classList.add("hidden");
  setBanner($("rule-form-error"), "danger", "");
}

function handleRuleFormSubmit(event) {
  event.preventDefault();
  if (!state.draftPolicy) return;

  const id = $("rule-id-input").value.trim();
  const pattern = $("rule-pattern-input").value;
  const action = $("rule-action-select").value;
  const errBox = $("rule-form-error");
  setBanner(errBox, "danger", "");

  if (!id) {
    setBanner(errBox, "danger", "Informe o identificador único (ID) da regra.");
    return;
  }
  if (!pattern) {
    setBanner(errBox, "danger", "Informe a expressão regular (pattern) da regra.");
    return;
  }

  const duplicate = state.draftPolicy.regex_rules.some(
    (r) => r.id === id && r.id !== state.editingRuleId
  );
  if (duplicate) {
    setBanner(errBox, "danger", `Já existe uma regra com o ID '${id}'. Use outro identificador.`);
    return;
  }

  const nextRule = { id, pattern, action };
  if (state.editingRuleId) {
    state.draftPolicy.regex_rules = state.draftPolicy.regex_rules.map((r) =>
      r.id === state.editingRuleId ? nextRule : r
    );
  } else {
    state.draftPolicy.regex_rules.push(nextRule);
  }

  resetRuleForm();
  markDraftMutated();
}

// --- Simulador Local (FR-019) ---

function handleRunSimulation() {
  if (!state.draftPolicy) return;
  const box = $("sim-result-box");
  const sampleDomain = $("sim-domain-input").value;
  const sampleText = $("sim-text-input").value;

  const result = simulatePolicy(state.draftPolicy, sampleDomain, sampleText);
  box.replaceChildren();
  box.classList.remove("hidden");

  const headerLine = el("div", "actions-row");
  const decLabel = {
    bypass_tls: "Bypass TLS (túnel bruto, sem inspeção)",
    inspect: "Inspecionado pelo motor DLP",
    passthrough: "Fora de monitored_domains (encaminhado sem inspeção)",
  }[result.domainDecision];

  headerLine.appendChild(el("strong", "", "Decisão de Domínio: "));
  headerLine.appendChild(
    el(
      "span",
      result.domainDecision === "bypass_tls" ? "badge badge-info" : "badge badge-neutral",
      decLabel
    )
  );
  if (result.matchedDomainPattern) {
    headerLine.appendChild(el("span", "mono small muted", `regra: ${result.matchedDomainPattern}`));
  }
  box.appendChild(headerLine);

  const verdictLine = el("div", "actions-row");
  verdictLine.appendChild(el("strong", "", "Veredito Efetivo: "));
  if (result.domainDecision !== "inspect") {
    verdictLine.appendChild(el("span", "badge badge-ok", "allow (sem inspeção de payload)"));
  } else if (result.finalAction === "block") {
    verdictLine.appendChild(el("span", "badge badge-danger", "block (HTTP 403 Forbidden)"));
  } else if (result.finalAction === "alert_only") {
    verdictLine.appendChild(el("span", "badge badge-warn", "alert_only (envio intacto + alerta Control Plane)"));
  } else {
    verdictLine.appendChild(el("span", "badge badge-ok", "allow (nenhuma regra acionada)"));
  }
  box.appendChild(verdictLine);

  if (result.matchedRules.length > 0) {
    const ul = el("ul", "diff-list");
    for (const m of result.matchedRules) {
      ul.appendChild(
        el(
          "li",
          "small mono",
          `${m.id} → ação efetiva: ${m.effectiveAction} (amostra mascarada: ${m.matchPreview})`
        )
      );
    }
    box.appendChild(ul);
  }

  for (const w of result.warnings) {
    box.appendChild(el("p", "alert-banner alert-warn", w));
  }
}

// --- Publicação com Detecção de Conflito e Diff Modal (US3) ---

async function handleOpenPublishModal() {
  if (!state.draftPolicy || !state.activePolicy) return;
  const feedback = $("policy-feedback-banner");
  setBanner(feedback, "info", "");

  const validation = validatePolicyStructure(state.draftPolicy);
  if (!validation.ok) {
    setBanner(feedback, "danger", validation.error);
    return;
  }

  state.conflictVersion = null;
  const conflictBox = $("publish-conflict-box");
  const reloadConflictBtn = $("publish-reload-conflict-btn");
  setBanner(conflictBox, "danger", "");
  reloadConflictBtn.classList.add("hidden");

  try {
    const check = await fetchPolicy(state.token, state.loadedVersion);
    if (!check.notModified && check.policy && check.policy.version !== state.loadedVersion) {
      state.conflictVersion = check.policy.version;
      setBanner(
        conflictBox,
        "danger",
        `Conflito detectado: a política no Control Plane foi atualizada externamente para "${check.policy.version}" (você iniciou editando "${state.loadedVersion}"). Recarregue para não sobrescrever ou confirme explicitamente a substituição.`
      );
      reloadConflictBtn.classList.remove("hidden");
    }
  } catch (err) {
    if (handleAuthErrorIfApplicable(err)) return;
    setBanner(feedback, "danger", err.message || "Falha ao verificar versão atual no Control Plane.");
    return;
  }

  renderPublishDiff(diffPolicies(state.activePolicy, state.draftPolicy));
  $("publish-modal").classList.remove("hidden");
}

function renderPublishDiff(diff) {
  const container = $("publish-diff-body");
  container.replaceChildren();

  if (!diff.hasChanges && !state.conflictVersion) {
    container.appendChild(
      el("p", "alert-banner alert-info", "Nenhuma alteração detectada em relação à política ativa atual.")
    );
  }

  const summary = el("div", "stack-sm");
  summary.appendChild(
    el(
      "p",
      "",
      `Versão: ${diff.versionChange.from} → ${diff.versionChange.to}`
    )
  );
  if (diff.versionChange.sameVersionWarning) {
    summary.appendChild(
      el(
        "p",
        "alert-banner alert-warn",
        "Atenção: a versão não foi alterada. Agentes usam a versão/ETag para detectar atualizações."
      )
    );
  }

  summary.appendChild(
    el("p", "", `Modo global: ${diff.modeChange.from} → ${diff.modeChange.to}`)
  );
  if (diff.modeChange.downgradeToAuditWarning) {
    summary.appendChild(
      el(
        "p",
        "alert-banner alert-warn",
        "Atenção: o modo global ficará em alert_only (bloqueios ativos suspensos nas estações)."
      )
    );
  }

  appendDiffList(summary, "Domínios monitorados adicionados", diff.monitoredDomains.added);
  appendDiffList(summary, "Domínios monitorados removidos", diff.monitoredDomains.removed);
  appendDiffList(summary, "Bypass TLS adicionados", diff.bypassDomains.added);
  appendDiffList(summary, "Bypass TLS removidos", diff.bypassDomains.removed);
  appendDiffList(
    summary,
    "Regras adicionadas",
    diff.regexRules.added.map((r) => `${r.id} (${r.action})`)
  );
  appendDiffList(
    summary,
    "Regras modificadas",
    diff.regexRules.modified.map((m) => `${m.after.id}: ${m.before.action} → ${m.after.action}`)
  );
  appendDiffList(
    summary,
    "Regras removidas",
    diff.regexRules.removed.map((r) => `${r.id} (${r.action})`)
  );

  container.appendChild(summary);
}

function appendDiffList(parent, title, entries) {
  if (!entries || entries.length === 0) return;
  const block = el("div", "");
  block.appendChild(el("strong", "small", `${title}:`));
  const ul = el("ul", "diff-list");
  for (const item of entries) {
    ul.appendChild(el("li", "mono small", item));
  }
  block.appendChild(ul);
  parent.appendChild(block);
}

function closePublishModal() {
  $("publish-modal").classList.add("hidden");
}

async function handleConfirmPublish() {
  if (!state.draftPolicy) return;
  const confirmBtn = $("publish-confirm-btn");
  const feedback = $("policy-feedback-banner");
  confirmBtn.disabled = true;

  try {
    const payload = normalizePolicyShape(state.draftPolicy);
    const res = await publishPolicy(state.token, payload);
    const published = normalizePolicyShape(res.policy);

    state.activePolicy = published;
    state.loadedVersion = published.version;
    state.draftPolicy = normalizePolicyShape(published);
    state.editingRuleId = null;
    state.versionManuallyEdited = false;

    closePublishModal();
    renderPolicyEditor();
    await refreshHealth();
    renderOverview();
    setBanner(
      feedback,
      "success",
      `Política "${published.version}" publicada com sucesso e ativa no cache do Control Plane.`
    );
  } catch (err) {
    closePublishModal();
    if (handleAuthErrorIfApplicable(err)) return;
    // Preserva 100% do rascunho para o analista corrigir e tentar novamente.
    setBanner(
      feedback,
      "danger",
      `Publicação rejeitada pelo Control Plane (rascunho preservado): ${err.message}`
    );
  } finally {
    confirmBtn.disabled = false;
  }
}

// --- JSON Avançado (US4) ---

function applyJSONTextToDraft(rawText) {
  const errBox = $("policy-json-error");
  setBanner(errBox, "danger", "");

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    setBanner(errBox, "danger", `JSON malformado: ${err.message}`);
    return;
  }

  const validation = validatePolicyStructure(parsed);
  if (!validation.ok) {
    setBanner(errBox, "danger", `Estrutura inválida: ${validation.error}`);
    return;
  }

  state.draftPolicy = validation.policy;
  state.versionManuallyEdited =
    state.activePolicy && validation.policy.version !== state.activePolicy.version;
  resetRuleForm();
  renderPolicyEditor();
  setBanner(
    $("policy-feedback-banner"),
    "info",
    "JSON aplicado ao rascunho visual. Revise as alterações e clique em 'Publicar Política' para enviar ao Control Plane."
  );
}

// --- Inicialização e Bindings ---

function bindEvents() {
  $("toggle-token-visibility").addEventListener("click", () => {
    const input = $("admin-token-input");
    const btn = $("toggle-token-visibility");
    const isSecret = input.type === "password";
    input.type = isSecret ? "text" : "password";
    btn.textContent = isSecret ? "Ocultar" : "Mostrar";
  });

  $("login-health-refresh").addEventListener("click", refreshHealth);
  $("login-form").addEventListener("submit", handleLoginSubmit);
  $("logout-btn").addEventListener("click", () => logout(""));
  $("global-refresh-btn").addEventListener("click", loadAllInitialData);

  for (const tabBtn of document.querySelectorAll(".nav-tab")) {
    tabBtn.addEventListener("click", () => switchTab(tabBtn.dataset.tab));
  }
  for (const gotoBtn of document.querySelectorAll("[data-goto]")) {
    gotoBtn.addEventListener("click", () => switchTab(gotoBtn.dataset.goto));
  }

  // Alertas
  $("alerts-filter-form").addEventListener("submit", (e) => {
    e.preventDefault();
    loadAlertsFromServer();
  });
  $("alerts-refresh-btn").addEventListener("click", loadAlertsFromServer);
  $("filter-clear-btn").addEventListener("click", () => {
    $("filter-hostname").value = "";
    $("filter-username").value = "";
    $("filter-action").value = "";
    $("filter-limit").value = "50";
    $("alerts-local-search").value = "";
    state.localSearch = "";
    loadAlertsFromServer();
  });
  $("alerts-local-search").addEventListener("input", (e) => {
    state.localSearch = e.target.value;
    renderAlertsTable();
  });
  $("alerts-autorefresh-toggle").addEventListener("change", syncAutoRefresh);
  $("alerts-autorefresh-interval").addEventListener("change", syncAutoRefresh);

  $("export-csv-btn").addEventListener("click", () => {
    const visible = filterAlertsLocally(state.alerts, state.localSearch);
    triggerDownload("oni-alertas.csv", alertsToCSV(visible), "text/csv;charset=utf-8");
  });
  $("export-json-btn").addEventListener("click", () => {
    const visible = filterAlertsLocally(state.alerts, state.localSearch);
    triggerDownload("oni-alertas.json", alertsToJSON(visible), "application/json;charset=utf-8");
  });
  $("alert-modal-close").addEventListener("click", closeAlertModal);

  // Política
  $("policy-reload-btn").addEventListener("click", () =>
    loadPolicyFromServer({ keepDraftIfDirty: false })
  );
  $("policy-discard-btn").addEventListener("click", () => {
    if (!state.activePolicy) return;
    state.draftPolicy = normalizePolicyShape(state.activePolicy);
    state.versionManuallyEdited = false;
    resetRuleForm();
    renderPolicyEditor();
    setBanner($("policy-feedback-banner"), "info", "Rascunho descartado; política ativa restaurada.");
  });

  $("policy-version-input").addEventListener("input", (e) => {
    if (!state.draftPolicy) return;
    state.draftPolicy.version = e.target.value;
    state.versionManuallyEdited = true;
    markDraftMutated({ autoVersion: false });
  });
  $("policy-suggest-version-btn").addEventListener("click", () => {
    if (!state.draftPolicy) return;
    state.draftPolicy.version = suggestNextVersion(state.draftPolicy.version);
    state.versionManuallyEdited = true;
    markDraftMutated({ autoVersion: false });
  });
  $("policy-mode-select").addEventListener("change", (e) => {
    if (!state.draftPolicy) return;
    state.draftPolicy.mode = e.target.value === "alert_only" ? "alert_only" : "block";
    markDraftMutated();
  });

  $("bypass-add-form").addEventListener("submit", (e) => {
    e.preventDefault();
    if (!state.draftPolicy) return;
    const input = $("bypass-domain-input");
    const norm = normalizeDomainPattern(input.value);
    if (!norm) return;
    if (!state.draftPolicy.bypass_tls_domains.includes(norm)) {
      state.draftPolicy.bypass_tls_domains.push(norm);
    }
    input.value = "";
    markDraftMutated();
  });

  $("monitored-add-form").addEventListener("submit", (e) => {
    e.preventDefault();
    if (!state.draftPolicy) return;
    const input = $("monitored-domain-input");
    const norm = normalizeDomainPattern(input.value);
    if (!norm) return;
    if (!state.draftPolicy.monitored_domains.includes(norm)) {
      state.draftPolicy.monitored_domains.push(norm);
    }
    input.value = "";
    markDraftMutated();
  });

  $("rule-editor-form").addEventListener("submit", handleRuleFormSubmit);
  $("rule-cancel-edit-btn").addEventListener("click", resetRuleForm);
  $("sim-run-btn").addEventListener("click", handleRunSimulation);

  $("policy-publish-btn").addEventListener("click", handleOpenPublishModal);
  $("publish-modal-close").addEventListener("click", closePublishModal);
  $("publish-cancel-btn").addEventListener("click", closePublishModal);
  $("publish-confirm-btn").addEventListener("click", handleConfirmPublish);
  $("publish-reload-conflict-btn").addEventListener("click", async () => {
    closePublishModal();
    await loadPolicyFromServer({ keepDraftIfDirty: false });
    setBanner(
      $("policy-feedback-banner"),
      "info",
      "Política recarregada com a versão mais recente do Control Plane."
    );
  });

  // JSON Avançado (US4)
  $("json-apply-btn").addEventListener("click", () => {
    applyJSONTextToDraft($("policy-json-textarea").value);
  });
  $("json-download-btn").addEventListener("click", () => {
    if (!state.draftPolicy) return;
    const ver = state.draftPolicy.version || "draft";
    triggerDownload(
      `oni-policy-${ver}.json`,
      `${JSON.stringify(state.draftPolicy, null, 2)}\n`,
      "application/json;charset=utf-8"
    );
  });
  $("json-copy-btn").addEventListener("click", async () => {
    const text = $("policy-json-textarea").value;
    try {
      await navigator.clipboard.writeText(text);
      setBanner($("policy-feedback-banner"), "success", "JSON da política copiado para a área de transferência.");
    } catch {
      setBanner($("policy-feedback-banner"), "warn", "Não foi possível copiar automaticamente; copie diretamente da caixa JSON.");
    }
  });
  $("json-file-input").addEventListener("change", async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const text = await file.text();
    $("policy-json-textarea").value = text;
    applyJSONTextToDraft(text);
    e.target.value = "";
  });
}

async function bootstrap() {
  bindEvents();
  await refreshHealth();

  const savedToken = window.sessionStorage.getItem(SESSION_KEY);
  if (savedToken) {
    const res = await validateAdminToken(savedToken).catch(() => ({ ok: false }));
    if (res.ok) {
      enterWorkspace(savedToken);
      await loadAllInitialData();
      return;
    }
    window.sessionStorage.removeItem(SESSION_KEY);
  }
}

bootstrap();
