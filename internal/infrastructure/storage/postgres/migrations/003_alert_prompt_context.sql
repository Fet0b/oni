-- 003: contexto textual sanitizado de prompt/requisição nos alertas DLP.
-- Migration incremental: alertas legados recebem '' e FALSE automaticamente.

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS sanitized_context TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS context_truncated BOOLEAN NOT NULL DEFAULT FALSE;
