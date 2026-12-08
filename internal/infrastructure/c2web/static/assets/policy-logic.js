// Lógica pura de política DLP no cliente, espelhando as regras de negócio de
// internal/domain/policy.go e internal/domain/inspection.go para edição,
// detecção de sobreposições, simulador local e resumo de diff pré-publicação.

/**
 * Normaliza um host (aceita também URL ou host:porta), removendo colchetes IPv6,
 * porta e ponto final, em minúsculas.
 */
export function normalizeHost(raw) {
  let value = String(raw || "").trim().toLowerCase();
  if (!value) {
    return "";
  }

  // Se o analista colar uma URL completa no simulador, extrai apenas o host.
  if (value.includes("://")) {
    try {
      const parsed = new URL(value);
      value = parsed.hostname.toLowerCase();
    } catch {
      value = value.split("://").pop() || "";
    }
  } else if (value.includes("/")) {
    value = value.split("/")[0];
  }

  // Trata IPv6 com porta ([::1]:443) ou host:porta.
  if (value.startsWith("[")) {
    const closeIdx = value.indexOf("]");
    if (closeIdx !== -1) {
      value = value.slice(1, closeIdx);
    }
  } else {
    const colonCount = (value.match(/:/g) || []).length;
    if (colonCount === 1) {
      value = value.split(":")[0];
    }
  }

  return value.replace(/\.+$/, "");
}

/**
 * Normaliza padrão de domínio exato ou curinga (*.dominio.com).
 */
export function normalizeDomainPattern(raw) {
  const trimmed = String(raw || "").trim().toLowerCase();
  if (!trimmed) {
    return "";
  }
  if (trimmed.startsWith("*.")) {
    const suffix = normalizeHost(trimmed.slice(2));
    return suffix ? `*.${suffix}` : "";
  }
  return normalizeHost(trimmed);
}

/**
 * Verifica correspondência exata ou por subdomínio curinga (*.dominio.com),
 * exigindo separador '.' (igual a domain.MatchDomainPattern no Go).
 */
export function matchDomainPattern(host, pattern) {
  const h = normalizeHost(host);
  const pat = normalizeDomainPattern(pattern);
  if (!h || !pat) {
    return false;
  }
  if (pat.startsWith("*.")) {
    const suffix = pat.slice(2);
    if (!suffix) {
      return false;
    }
    return h.endsWith(`.${suffix}`);
  }
  return h === pat;
}

/**
 * Decide tratamento de domínio espelhando domain.Policy.DecideDomain:
 * 1) bypass_tls_domains vence sempre;
 * 2) monitored_domains vazia inspeciona todos os demais;
 * 3) caso contrário exige match em monitored_domains.
 */
export function decideDomain(policy, rawHost) {
  const normalizedHost = normalizeHost(rawHost);
  if (!policy || !normalizedHost) {
    return { normalizedHost, decision: "passthrough", matchedPattern: null };
  }

  for (const pat of policy.bypass_tls_domains || []) {
    if (matchDomainPattern(normalizedHost, pat)) {
      return { normalizedHost, decision: "bypass_tls", matchedPattern: pat };
    }
  }

  const monitored = policy.monitored_domains || [];
  if (monitored.length === 0) {
    return { normalizedHost, decision: "inspect", matchedPattern: "(todos os domínios)" };
  }

  for (const pat of monitored) {
    if (matchDomainPattern(normalizedHost, pat)) {
      return { normalizedHost, decision: "inspect", matchedPattern: pat };
    }
  }

  return { normalizedHost, decision: "passthrough", matchedPattern: null };
}

/**
 * Identifica entradas idênticas ou cobertas entre monitored_domains e bypass_tls_domains.
 */
export function findDomainOverlaps(policy) {
  const monitored = (policy && policy.monitored_domains) || [];
  const bypass = (policy && policy.bypass_tls_domains) || [];
  const overlaps = [];

  for (const m of monitored) {
    for (const b of bypass) {
      const mNorm = normalizeDomainPattern(m);
      const bNorm = normalizeDomainPattern(b);
      if (!mNorm || !bNorm) continue;
      if (
        mNorm === bNorm ||
        (!mNorm.startsWith("*.") && matchDomainPattern(mNorm, bNorm)) ||
        (!bNorm.startsWith("*.") && matchDomainPattern(bNorm, mNorm))
      ) {
        overlaps.push(`${mNorm} ↔ ${bNorm}`);
      }
    }
  }
  return Array.from(new Set(overlaps));
}

function detectRE2Caveats(pattern) {
  const caveats = [];
  if (/\(\?[imsU-]+\)/.test(pattern)) {
    caveats.push("usa flags inline do Go RE2 (ex.: (?i)), que diferem da sintaxe RegExp do navegador");
  }
  if (/\\[Az]/.test(pattern)) {
    caveats.push("usa âncoras \\A/\\z do Go RE2 não suportadas nativamente no RegExp JS");
  }
  return caveats;
}

/**
 * Simula localmente domínio + texto de amostra contra o rascunho atual.
 */
export function simulatePolicy(policy, sampleDomain, sampleText) {
  const warnings = [];
  const domainOutcome = sampleDomain.trim()
    ? decideDomain(policy, sampleDomain)
    : { normalizedHost: "", decision: "inspect", matchedPattern: "(não informado — simulando apenas regras)" };

  const matchedRules = [];
  const text = String(sampleText || "");
  const activeReplaceRules = [];

  for (const rule of (policy && policy.regex_rules) || []) {
    const caveats = detectRE2Caveats(rule.pattern);
    if (caveats.length > 0) {
      warnings.push(`Regra ${rule.id}: ${caveats.join("; ")}. Validação definitiva ocorre no Control Plane.`);
      continue;
    }

    try {
      const re = new RegExp(rule.pattern);
      const match = re.exec(text);
      if (match) {
        // Modo global alert_only suspende apenas block; replace continua ativa (FR-008).
        let effectiveAction = rule.action;
        if (policy.mode === "alert_only" && effectiveAction === "block") {
          effectiveAction = "alert_only";
        }
        matchedRules.push({
          id: rule.id,
          pattern: rule.pattern,
          ruleAction: rule.action,
          effectiveAction,
          replacement: effectiveAction === "replace" ? String(rule.replacement || "") : "",
          matchPreview: maskPreview(match[0]),
        });
        if (effectiveAction === "replace") {
          activeReplaceRules.push(rule);
        }
      }
    } catch (err) {
      warnings.push(`Regra ${rule.id}: padrão incompatível ou inválido no navegador (${err.message}).`);
    }
  }

  let finalAction = "allow";
  let replacedText = null;
  if (domainOutcome.decision === "inspect" && matchedRules.length > 0) {
    if (matchedRules.some((r) => r.effectiveAction === "block")) {
      finalAction = "block";
    } else if (matchedRules.some((r) => r.effectiveAction === "replace")) {
      finalAction = "replace";
      let out = text;
      for (const rule of activeReplaceRules) {
        const globalRe = new RegExp(rule.pattern, "g");
        const repl = String(rule.replacement || "");
        out = out.replace(globalRe, () => repl);
      }
      replacedText = out;
    } else {
      finalAction = "alert_only";
    }
  }

  return {
    normalizedHost: domainOutcome.normalizedHost,
    domainDecision: domainOutcome.decision,
    matchedDomainPattern: domainOutcome.matchedPattern,
    matchedRules,
    finalAction,
    replacedText,
    warnings,
  };
}

function maskPreview(secret) {
  const chars = Array.from(String(secret || ""));
  if (chars.length <= 4) {
    return "****";
  }
  return chars.slice(0, 4).join("") + "*".repeat(chars.length - 4);
}

/**
 * Gera uma sugestão de versão UTC distinta da versão atual carregada.
 */
export function suggestNextVersion(currentVersion) {
  const now = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  const stamp = `${now.getUTCFullYear()}${pad(now.getUTCMonth() + 1)}${pad(now.getUTCDate())}T${pad(now.getUTCHours())}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}Z`;
  let candidate = `${stamp}-cp`;
  if (candidate === currentVersion) {
    candidate = `${stamp}-cp-2`;
  }
  return candidate;
}

/**
 * Compara a política ativa carregada com o rascunho atual gerando resumo estruturado.
 */
export function diffPolicies(active, draft) {
  const a = normalizePolicyShape(active);
  const d = normalizePolicyShape(draft);

  const monSetA = new Set(a.monitored_domains);
  const monSetD = new Set(d.monitored_domains);
  const monitoredAdded = d.monitored_domains.filter((x) => !monSetA.has(x));
  const monitoredRemoved = a.monitored_domains.filter((x) => !monSetD.has(x));

  const bypSetA = new Set(a.bypass_tls_domains);
  const bypSetD = new Set(d.bypass_tls_domains);
  const bypassAdded = d.bypass_tls_domains.filter((x) => !bypSetA.has(x));
  const bypassRemoved = a.bypass_tls_domains.filter((x) => !bypSetD.has(x));

  const mapA = new Map(a.regex_rules.map((r) => [r.id, r]));
  const mapD = new Map(d.regex_rules.map((r) => [r.id, r]));

  const rulesAdded = d.regex_rules.filter((r) => !mapA.has(r.id));
  const rulesRemoved = a.regex_rules.filter((r) => !mapD.has(r.id));
  const rulesModified = [];
  for (const r of d.regex_rules) {
    const prev = mapA.get(r.id);
    if (
      prev &&
      (prev.pattern !== r.pattern ||
        prev.action !== r.action ||
        String(prev.replacement || "") !== String(r.replacement || ""))
    ) {
      rulesModified.push({ before: prev, after: r });
    }
  }

  const versionChanged = a.version !== d.version;
  const modeChanged = a.mode !== d.mode;
  const captureChanged = a.capture_context !== d.capture_context;
  const maxContextChanged = a.max_context_bytes !== d.max_context_bytes;
  const hasChanges =
    versionChanged ||
    modeChanged ||
    captureChanged ||
    maxContextChanged ||
    monitoredAdded.length > 0 ||
    monitoredRemoved.length > 0 ||
    bypassAdded.length > 0 ||
    bypassRemoved.length > 0 ||
    rulesAdded.length > 0 ||
    rulesRemoved.length > 0 ||
    rulesModified.length > 0;

  return {
    versionChange: {
      from: a.version,
      to: d.version,
      changed: versionChanged,
      sameVersionWarning: !versionChanged && hasChanges,
    },
    modeChange: {
      changed: modeChanged,
      from: a.mode,
      to: d.mode,
      downgradeToAuditWarning: d.mode === "alert_only" && (modeChanged || a.mode !== "alert_only"),
    },
    captureContextChange: {
      changed: captureChanged,
      from: a.capture_context,
      to: d.capture_context,
    },
    maxContextBytesChange: {
      changed: maxContextChanged,
      from: a.max_context_bytes,
      to: d.max_context_bytes,
    },
    monitoredDomains: { added: monitoredAdded, removed: monitoredRemoved },
    bypassDomains: { added: bypassAdded, removed: bypassRemoved },
    regexRules: { added: rulesAdded, removed: rulesRemoved, modified: rulesModified },
    hasChanges,
  };
}

export const DEFAULT_MAX_CONTEXT_BYTES = 8192;
export const MIN_ALLOWED_CONTEXT_BYTES = 256;
export const MAX_ALLOWED_CONTEXT_BYTES = 32768;

export function normalizePolicyShape(raw) {
  if (!raw || typeof raw !== "object") {
    return {
      version: "",
      mode: "block",
      capture_context: true,
      max_context_bytes: DEFAULT_MAX_CONTEXT_BYTES,
      monitored_domains: [],
      bypass_tls_domains: [],
      regex_rules: [],
    };
  }
  let maxBytes = DEFAULT_MAX_CONTEXT_BYTES;
  if (raw.max_context_bytes !== undefined && raw.max_context_bytes !== null && raw.max_context_bytes !== "") {
    const parsedMax = Number(raw.max_context_bytes);
    if (!Number.isNaN(parsedMax) && parsedMax !== 0) {
      maxBytes = Math.trunc(parsedMax);
    }
  }
  return {
    version: String(raw.version || "").trim(),
    mode: raw.mode === "alert_only" ? "alert_only" : "block",
    capture_context: raw.capture_context !== false,
    max_context_bytes: maxBytes,
    monitored_domains: Array.isArray(raw.monitored_domains)
      ? raw.monitored_domains.map(normalizeDomainPattern).filter(Boolean)
      : [],
    bypass_tls_domains: Array.isArray(raw.bypass_tls_domains)
      ? raw.bypass_tls_domains.map(normalizeDomainPattern).filter(Boolean)
      : [],
    regex_rules: Array.isArray(raw.regex_rules)
      ? raw.regex_rules.map((r) => {
          let action = "block";
          if (r && r.action === "alert_only") {
            action = "alert_only";
          } else if (r && r.action === "replace") {
            action = "replace";
          }
          const out = {
            id: String((r && r.id) || "").trim(),
            pattern: String((r && r.pattern) || ""),
            action,
          };
          if (action === "replace") {
            out.replacement = String((r && r.replacement) || "");
          }
          return out;
        })
      : [],
  };
}

/**
 * Valida a estrutura básica de uma política importada ou prestes a ser publicada.
 */
export function validatePolicyStructure(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { ok: false, error: "O documento JSON deve ser um objeto representando a política." };
  }
  if (typeof obj.version !== "string" || obj.version.trim() === "") {
    return { ok: false, error: "Campo obrigatório 'version' ausente ou vazio." };
  }
  if (obj.mode !== "block" && obj.mode !== "alert_only") {
    return { ok: false, error: "Campo 'mode' deve ser exatamente 'block' ou 'alert_only'." };
  }
  if (!Array.isArray(obj.monitored_domains) || !Array.isArray(obj.bypass_tls_domains)) {
    return { ok: false, error: "'monitored_domains' e 'bypass_tls_domains' devem ser arrays de strings." };
  }
  if (obj.capture_context !== undefined && typeof obj.capture_context !== "boolean") {
    return { ok: false, error: "Campo 'capture_context' deve ser booleano (true ou false)." };
  }
  if (obj.max_context_bytes !== undefined && obj.max_context_bytes !== null && obj.max_context_bytes !== "") {
    const n = Number(obj.max_context_bytes);
    if (
      !Number.isInteger(n) ||
      (n !== 0 && (n < MIN_ALLOWED_CONTEXT_BYTES || n > MAX_ALLOWED_CONTEXT_BYTES))
    ) {
      return {
        ok: false,
        error: `Campo 'max_context_bytes' deve ser um inteiro entre ${MIN_ALLOWED_CONTEXT_BYTES} e ${MAX_ALLOWED_CONTEXT_BYTES} bytes.`,
      };
    }
  }
  if (!Array.isArray(obj.regex_rules)) {
    return { ok: false, error: "'regex_rules' deve ser um array de regras." };
  }

  const seenIDs = new Set();
  for (let i = 0; i < obj.regex_rules.length; i += 1) {
    const r = obj.regex_rules[i];
    if (!r || typeof r !== "object") {
      return { ok: false, error: `Regra na posição ${i} deve ser um objeto.` };
    }
    const id = typeof r.id === "string" ? r.id.trim() : "";
    if (!id) {
      return { ok: false, error: `Regra na posição ${i} está com 'id' vazio.` };
    }
    if (seenIDs.has(id)) {
      return { ok: false, error: `ID de regra duplicado: '${id}'.` };
    }
    seenIDs.add(id);

    if (typeof r.pattern !== "string" || r.pattern === "") {
      return { ok: false, error: `Regra '${id}' está com 'pattern' vazio.` };
    }
    if (r.action !== "block" && r.action !== "replace" && r.action !== "alert_only") {
      return {
        ok: false,
        error: `Regra '${id}' possui 'action' inválida (use 'block', 'replace' ou 'alert_only').`,
      };
    }
    if (r.action === "replace" && (typeof r.replacement !== "string" || r.replacement.trim() === "")) {
      return {
        ok: false,
        error: `Regra '${id}' com ação 'replace' exige o campo 'replacement' não vazio.`,
      };
    }
  }

  return { ok: true, policy: normalizePolicyShape(obj) };
}
