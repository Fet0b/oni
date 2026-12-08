package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Fet0b/oni/internal/domain"
)

// inspectedBody descreve o corpo de uma requisição já lido para inspeção.
//
// Em Go, r.Body é um io.ReadCloser de leitura única: depois de ler, o stream acabou.
// Por isso guardamos `restored` (io.MultiReader com os bytes lidos + o resto do stream)
// e só o substituímos por um corpo reescrito quando a política manda sanitizar.
type inspectedBody struct {
	restored  io.ReadCloser
	truncated bool
	// text é o conteúdo (já descomprimido, se gzip) enviado ao motor DLP.
	text []byte
	// gzipped: o corpo original estava em gzip e foi descomprimido com sucesso.
	gzipped bool
	// rewritable: textual, dentro do limite e UTF-8 válido, logo seguro para reescrever.
	rewritable bool
	// textual: conteúdo UTF-8 textual (mesmo quando truncado acima do limite de reescrita),
	// liberado para captura segura de contexto sanitizado ao redor de violações.
	textual bool
	json    bool
}

// inspectRequestBody lê no máximo maxBytes do corpo, restaura o stream e prepara a amostra.
// Descomprime gzip com io.LimitReader(maxBytes+1) para impedir "zip bomb" (CWE-409).
func inspectRequestBody(body io.ReadCloser, h http.Header, maxBytes int64) (*inspectedBody, error) {
	sample, truncated, restored, err := readAndRestoreBody(body, maxBytes)
	if err != nil {
		return nil, err
	}
	ib := &inspectedBody{restored: restored, truncated: truncated, text: sample}

	mediaType := ""
	if ct := h.Get("Content-Type"); ct != "" {
		if mt, _, perr := mime.ParseMediaType(ct); perr == nil {
			mediaType = strings.ToLower(mt)
		}
	}
	ib.json = mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
	textual := mediaType == "" || ib.json || strings.HasPrefix(mediaType, "text/") ||
		mediaType == "application/x-www-form-urlencoded" || mediaType == "application/xml" ||
		strings.HasSuffix(mediaType, "+xml") || mediaType == "application/javascript"

	encoding := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	switch encoding {
	case "", "identity":
		if truncated {
			// Em corpos maiores que maxBytes, o corte fixo pode partir uma runa UTF-8 no final;
			// aparar até 3 bytes incompletos preserva a classificação textual sem ativar reescrita.
			trimmed := trimIncompleteTrailingUTF8(sample)
			if textual && utf8.Valid(trimmed) {
				ib.text = trimmed
				ib.textual = true
			}
			ib.rewritable = false
		} else {
			ib.textual = textual && utf8.Valid(sample)
			ib.rewritable = ib.textual
		}
	case "gzip":
		if !truncated && len(sample) > 0 {
			if plain, ok := gunzipLimited(sample, maxBytes); ok {
				ib.text = plain
				ib.gzipped = true
				ib.textual = textual && utf8.Valid(plain)
				ib.rewritable = ib.textual
			}
		}
	}
	return ib, nil
}

// trimIncompleteTrailingUTF8 remove no máximo 3 bytes de uma runa UTF-8 partida
// exclusivamente pelo corte arbitrário no teto maxBytes do proxy.
func trimIncompleteTrailingUTF8(b []byte) []byte {
	for i := 0; i < 3 && len(b) > 0; i++ {
		r, size := utf8.DecodeLastRune(b)
		if r == utf8.RuneError && size == 1 {
			b = b[:len(b)-1]
			continue
		}
		break
	}
	return b
}

func gunzipLimited(data []byte, maxBytes int64) ([]byte, bool) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	plain, err := io.ReadAll(io.LimitReader(zr, maxBytes+1))
	if err != nil || int64(len(plain)) > maxBytes {
		return nil, false
	}
	return plain, true
}

func gzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// applyReplacement sanitiza outReq (URL, cabeçalhos e corpo) conforme a decisão `replace`.
// Corpo reescrito: recalcula Content-Length e remove Transfer-Encoding para o destino
// receber um HTTP bem formado. Corpos binários/truncados seguem íntegros (fail-open).
func applyReplacement(outReq *http.Request, ib *inspectedBody, d domain.InspectionDecision, logger *slog.Logger) {
	if d.Action != domain.DecisionReplace {
		return
	}

	if d.ReplacedURL != "" {
		if u, err := url.Parse(d.ReplacedURL); err == nil {
			outReq.URL.Path = u.Path
			outReq.URL.RawPath = u.RawPath
			outReq.URL.RawQuery = u.RawQuery
		} else {
			logger.Warn("replaced URL invalid; keeping original URL", "err", err)
		}
	}

	for key, vals := range d.ReplacedHeaders {
		outReq.Header.Del(key)
		for _, v := range vals {
			outReq.Header.Add(key, v)
		}
	}

	if !d.BodyModified {
		return
	}
	if ib == nil || !ib.rewritable {
		logger.Warn("replace matched a non-rewritable body (binary, truncated or undecodable); forwarding original body")
		return
	}

	newBody := d.ReplacedBody
	if ib.gzipped {
		compressed, err := gzipBytes(newBody)
		if err != nil {
			logger.Warn("failed re-compressing sanitized body; forwarding original body", "err", err)
			return
		}
		newBody = compressed
	}

	_ = ib.restored.Close()
	outReq.Body = io.NopCloser(bytes.NewReader(newBody))
	outReq.ContentLength = int64(len(newBody))
	outReq.Header.Set("Content-Length", strconv.Itoa(len(newBody)))
	outReq.TransferEncoding = nil
	outReq.Header.Del("Transfer-Encoding")
}
