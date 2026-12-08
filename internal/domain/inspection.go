package domain

import (
	"bytes"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"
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
	// RawSecret: valores únicos casados pela regra neste local, na ordem de aparição,
	// separados por "\n". Só sai da estação rumo ao Control Plane (nunca para logs).
	RawSecret string
	// Replacement: texto substituto da regra quando EffectiveAction == replace.
	Replacement string
}

// ReplaceMode define como o texto substituto é escapado conforme o contexto em que entra.
type ReplaceMode uint8

const (
	// ReplaceModePlain insere o texto substituto literalmente (texto, formulários).
	ReplaceModePlain ReplaceMode = iota
	// ReplaceModeJSON escapa aspas, barras e controles para manter o JSON bem formado.
	ReplaceModeJSON
	// ReplaceModeURL aplica percent-encoding para manter a URL válida.
	ReplaceModeURL
)

// InspectionRequest é a representação pura (desacoplada de net/http) dos dados
// extraídos de uma requisição web para avaliação pelo motor DLP.
type InspectionRequest struct {
	Host          string
	Method        string
	URL           string
	Headers       map[string][]string
	BodySample    []byte
	BodyTruncated bool
	// BodyIsJSON indica que BodySample é JSON: o texto substituto é escapado como string JSON.
	BodyIsJSON bool
	// BodyTextual indica que BodySample contém texto UTF-8 válido (não binário),
	// apto para captura segura de contexto sanitizado em caso de violação DLP.
	BodyTextual bool
	Username    string
	Hostname    string
}

// InspectionDecision consolida o veredito final, as regras acionadas e a URL mascarada.
type InspectionDecision struct {
	Action        DecisionAction
	MatchedRules  []RuleMatch
	PrimaryRuleID string
	MaskedURL     string

	// ReplacedURL: URL sanitizada (somente quando Action == replace e houve match na URL).
	ReplacedURL string
	// ReplacedBody: corpo sanitizado in-place, preservando a ordem original do texto.
	ReplacedBody []byte
	// BodyModified indica que ReplacedBody deve substituir o stream enviado ao destino.
	BodyModified bool
	// ReplacedHeaders: cabeçalhos sanitizados (chave canônica -> todos os valores).
	ReplacedHeaders map[string][]string
	// SanitizedContext carrega um recorte textual do prompt já com todas as credenciais
	// mascaradas ou substituídas, preenchido somente quando há violação e BodyTextual == true.
	SanitizedContext string
	// ContextTruncated indica que o corpo original excedeu EffectiveMaxContextBytes() ou
	// já veio truncado pelo limite de inspeção do proxy.
	ContextTruncated bool

	// secrets: segredos únicos de toda a requisição, na ordem de aparição (URL, cabeçalhos, corpo).
	secrets []string
}

// occurrence guarda a posição de um segredo para ordenar por aparição no conteúdo enviado.
type occurrence struct {
	rank   int // 0 = URL, 1 = cabeçalhos, 2 = corpo
	seq    int // índice da linha de cabeçalho (0 para URL/corpo)
	offset int // posição do início do match dentro do texto
	secret string
}

// Evaluate analisa URL, cabeçalhos e amostra do corpo contra todas as regras pré-compiladas.
// Precedência (FR-007): block > replace > alert_only. No modo global alert_only apenas as
// regras block são rebaixadas; as regras replace continuam ativas (FR-008).
func (p *Policy) Evaluate(req InspectionRequest) InspectionDecision {
	decision := InspectionDecision{
		Action:    DecisionAllow,
		MaskedURL: req.URL,
	}
	// Bypass TLS tem precedência máxima (FR-010): nunca lemos nem alteramos o conteúdo.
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

	var (
		urlSecrets     []string
		occs           []occurrence
		hasBodyMatch   bool
		firstBodyStart int
		firstBodyEnd   int
	)
	bodyText := string(req.BodySample)

	// record converte os intervalos casados em RuleMatch + ocorrências ordenáveis.
	record := func(rule RegexRule, eff RuleAction, loc MatchLocation, rank, seq int, text string) {
		idxs := rule.FindAllStringIndex(text)
		if len(idxs) == 0 {
			return
		}
		secrets := make([]string, 0, len(idxs))
		for _, ix := range idxs {
			s := text[ix[0]:ix[1]]
			secrets = append(secrets, s)
			occs = append(occs, occurrence{rank: rank, seq: seq, offset: ix[0], secret: s})
			if loc == LocationBody && (!hasBodyMatch || ix[0] < firstBodyStart) {
				hasBodyMatch = true
				firstBodyStart = ix[0]
				firstBodyEnd = ix[1]
			}
		}
		if loc == LocationURL {
			urlSecrets = append(urlSecrets, secrets...)
		}
		m := RuleMatch{
			RuleID:          rule.ID,
			EffectiveAction: eff,
			Location:        loc,
			MaskedSnippet:   MaskSecret(secrets[0]),
			RawSecret:       strings.Join(uniqueStrings(secrets), "\n"),
		}
		if eff == RuleActionReplace {
			m.Replacement = rule.Replacement
		}
		decision.MatchedRules = append(decision.MatchedRules, m)
	}

	for _, rule := range p.RegexRules {
		eff := rule.Action
		if p.Mode == PolicyModeAlertOnly && eff == RuleActionBlock {
			eff = RuleActionAlertOnly // Só block é suspenso; replace continua ativa.
		}

		record(rule, eff, LocationURL, 0, 0, req.URL)

		headerSeq := 0
		for _, key := range headerKeys {
			for _, val := range req.Headers[key] {
				headerSeq++
				record(rule, eff, LocationHeader, 1, headerSeq, key+": "+val)
			}
		}

		if bodyText != "" {
			record(rule, eff, LocationBody, 2, 0, bodyText)
		}
	}

	if len(decision.MatchedRules) == 0 {
		return decision
	}

	sort.SliceStable(occs, func(i, j int) bool {
		a, b := occs[i], occs[j]
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		if a.seq != b.seq {
			return a.seq < b.seq
		}
		return a.offset < b.offset
	})
	ordered := make([]string, 0, len(occs))
	for _, o := range occs {
		ordered = append(ordered, o.secret)
	}
	decision.secrets = uniqueStrings(ordered)

	if len(urlSecrets) > 0 {
		decision.MaskedURL = MaskURL(req.URL, urlSecrets)
	}

	// Resolução de conflito: block > replace > alert_only.
	firstBlockID, firstReplaceID, firstAlertID := "", "", ""
	for _, m := range decision.MatchedRules {
		switch m.EffectiveAction {
		case RuleActionBlock:
			if firstBlockID == "" {
				firstBlockID = m.RuleID
			}
		case RuleActionReplace:
			if firstReplaceID == "" {
				firstReplaceID = m.RuleID
			}
		default:
			if firstAlertID == "" {
				firstAlertID = m.RuleID
			}
		}
	}

	switch {
	case firstBlockID != "":
		decision.Action = DecisionBlock
		decision.PrimaryRuleID = firstBlockID
	case firstReplaceID != "":
		decision.Action = DecisionReplace
		decision.PrimaryRuleID = firstReplaceID
		p.applyReplacements(&decision, req, headerKeys)
	default:
		decision.Action = DecisionAlertOnly
		decision.PrimaryRuleID = firstAlertID
	}

	// Extração ocorre exclusivamente após confirmar violação DLP (match-only):
	// tráfego permitido retorna antes sem nenhuma alocação adicional de contexto.
	decision.SanitizedContext, decision.ContextTruncated = p.extractSanitizedContext(
		bodyText,
		req.BodyTextual,
		req.BodyTruncated,
		hasBodyMatch,
		firstBodyStart,
		firstBodyEnd,
	)
	return decision
}

// extractSanitizedContext recorta a janela configurável (padrão 8 KB, teto 32 KB) em
// fronteiras UTF-8 válidas ANTES de executar as substituições/mascaramentos, mantendo
// CPU e memória proporcionais ao recorte mesmo quando BodySample tem até 2 MB.
func (p *Policy) extractSanitizedContext(
	bodyText string,
	bodyTextual bool,
	bodyTruncated bool,
	hasBodyMatch bool,
	firstStart int,
	firstEnd int,
) (string, bool) {
	if !p.ContextCaptureEnabled() || !bodyTextual || bodyText == "" {
		return "", false
	}

	const (
		leftEllipsis  = "... "
		rightEllipsis = " ..."
	)

	maxBytes := p.EffectiveMaxContextBytes()
	start, end := 0, len(bodyText)

	if len(bodyText) > maxBytes {
		if !hasBodyMatch || firstEnd <= maxBytes-len(rightEllipsis) {
			end = maxBytes - len(rightEllipsis)
		} else {
			// Quando o primeiro segredo aparece após o recorte inicial, centralizamos
			// a janela ao redor do ponto médio da ocorrência para preservar contexto antes e depois.
			mid := firstStart + (firstEnd-firstStart)/2
			budget := maxBytes - len(leftEllipsis) - len(rightEllipsis)
			start = mid - budget/2
			if start < 0 {
				start = 0
			}
			end = start + budget
			if end >= len(bodyText) {
				end = len(bodyText)
				leftBudget := maxBytes - len(leftEllipsis)
				start = end - leftBudget
				if start < 0 {
					start = 0
				}
			}
		}
	} else if bodyTruncated && len(bodyText) > maxBytes-len(rightEllipsis) {
		end = maxBytes - len(rightEllipsis)
	}

	// Em Go, strings são slices de bytes UTF-8; cortar índices arbitrários pode partir
	// caracteres multibyte (acentos, emojis). Ajustamos início/fim para fronteiras de runa válidas.
	start = alignUTF8StartForward(bodyText, start, end)
	end = alignUTF8EndBackward(bodyText, start, end)

	cutLeft := start > 0
	cutRight := end < len(bodyText) || bodyTruncated

	sanitized := p.sanitizeContextWindow(bodyText[start:end])

	prefix := ""
	if cutLeft {
		prefix = leftEllipsis
	}
	suffix := ""
	if cutRight {
		suffix = rightEllipsis
	}

	// Caso uma regra replace possua texto substituto maior que a credencial original,
	// garantimos o respeito estrito ao teto EffectiveMaxContextBytes sem quebrar UTF-8.
	if len(prefix)+len(sanitized)+len(suffix) > maxBytes {
		cutRight = true
		suffix = rightEllipsis
		avail := maxBytes - len(prefix) - len(suffix)
		if avail < 0 {
			avail = 0
		}
		sanitized = truncateUTF8ToMaxBytes(sanitized, avail)
	}

	return prefix + sanitized + suffix, cutLeft || cutRight
}

func (p *Policy) sanitizeContextWindow(window string) string {
	out := window
	for _, rule := range p.RegexRules {
		eff := rule.Action
		if p.Mode == PolicyModeAlertOnly && eff == RuleActionBlock {
			eff = RuleActionAlertOnly
		}
		if eff == RuleActionReplace {
			out = rule.ReplaceAllLiteral(out, rule.Replacement)
		} else {
			out = rule.ReplaceAllFunc(out, MaskSecret)
		}
	}
	return out
}

func alignUTF8StartForward(s string, idx, limit int) int {
	if idx <= 0 {
		return 0
	}
	if idx > limit {
		return limit
	}
	for idx < limit && !utf8.RuneStart(s[idx]) {
		idx++
	}
	return idx
}

func alignUTF8EndBackward(s string, start, end int) int {
	if end >= len(s) {
		return len(s)
	}
	if end <= start {
		return start
	}
	for end > start && !utf8.RuneStart(s[end]) {
		end--
	}
	return end
}

func truncateUTF8ToMaxBytes(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// applyReplacements gera URL/corpo/cabeçalhos sanitizados. A substituição é in-place:
// só os trechos casados mudam; todo o resto do texto do usuário mantém a ordem original.
func (p *Policy) applyReplacements(d *InspectionDecision, req InspectionRequest, headerKeys []string) {
	if out, changed := p.ReplaceText(req.URL, ReplaceModeURL); changed {
		d.ReplacedURL = out
	}

	// Corpo truncado (acima do limite de inspeção) não sofre reescrita parcial: fail-open.
	if !req.BodyTruncated && len(req.BodySample) > 0 {
		mode := ReplaceModePlain
		if req.BodyIsJSON {
			mode = ReplaceModeJSON
		}
		if out, changed := p.ReplaceText(string(req.BodySample), mode); changed {
			d.ReplacedBody = []byte(out)
			d.BodyModified = true
		}
	}

	for _, key := range headerKeys {
		vals := req.Headers[key]
		newVals := make([]string, len(vals))
		changedAny := false
		for i, v := range vals {
			out, changed := p.ReplaceText(v, ReplaceModePlain)
			newVals[i] = out
			changedAny = changedAny || changed
		}
		if changedAny {
			if d.ReplacedHeaders == nil {
				d.ReplacedHeaders = make(map[string][]string)
			}
			d.ReplacedHeaders[key] = newVals
		}
	}
}

// ReplaceText aplica, na ordem da política, todas as regras `replace` ao texto informado.
func (p *Policy) ReplaceText(text string, mode ReplaceMode) (string, bool) {
	if p == nil || text == "" {
		return text, false
	}
	out := text
	for _, rule := range p.RegexRules {
		if rule.Action != RuleActionReplace {
			continue
		}
		out = rule.ReplaceAllLiteral(out, escapeReplacement(rule.Replacement, mode))
	}
	return out, out != text
}

func escapeReplacement(repl string, mode ReplaceMode) string {
	switch mode {
	case ReplaceModeJSON:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(repl) // Encode de string nunca falha.
		quoted := strings.TrimSuffix(buf.String(), "\n")
		return quoted[1 : len(quoted)-1] // remove as aspas externas.
	case ReplaceModeURL:
		escaped := url.PathEscape(repl)
		// PathEscape preserva '=' e '&', que atuam como delimitadores em query strings;
		// escapamos ambos para impedir injeção de parâmetros extras na URL encaminhada.
		escaped = strings.ReplaceAll(escaped, "&", "%26")
		escaped = strings.ReplaceAll(escaped, "=", "%3D")
		return escaped
	default:
		return repl
	}
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// CapturedSecrets retorna os segredos únicos da requisição na ordem em que aparecem.
func (d InspectionDecision) CapturedSecrets() []string {
	return append([]string(nil), d.secrets...)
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
