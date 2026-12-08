-- 002: suporte à ação `replace`, captura de segredo em texto claro e Logs de Auditoria.
-- A 001_init.sql já foi aplicada em bancos existentes; por isso esta migration é incremental.

-- Recria a constraint de ação incluindo `replace` (nome padrão gerado pelo CHECK inline da 001).
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_action_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_action_check
    CHECK (action IN ('block', 'replace', 'alert_only'));

-- Alertas legados recebem '' automaticamente (sem texto claro disponível).
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS raw_secret TEXT NOT NULL DEFAULT '';

-- Logs de Auditoria: somente INSERT pela aplicação; details nunca guarda segredos/tokens.
CREATE TABLE IF NOT EXISTS audit_logs (
    id          TEXT PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL CHECK (action IN ('reveal_secret', 'export_alerts', 'publish_policy')),
    target_type TEXT NOT NULL,
    target_id   TEXT NOT NULL,
    details     JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_occurred_at ON audit_logs (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action      ON audit_logs (action);
