# Política de Segurança (`SECURITY.md`)

## Versões Suportadas

Este projeto recebe correções de segurança na branch principal (`main`) e nas features ativas em desenvolvimento incremental:

| Branch / Série | Status | Suporte de Segurança |
|---|---|---|
| `main` (Fases 1–3) | Ativa | Sim |
| Releases / commits anteriores | Descontinuada | Não |

---

## Como Reportar Vulnerabilidades (Divulgação Responsável)

Se você identificar uma vulnerabilidade de segurança no **Oni**, **não abra uma issue pública**.

1. Utilize **GitHub Security Advisories** (*Report a vulnerability* na aba *Security* do repositório) para envio privado diretamente ao mantenedor.
2. Inclua no relato:
   - Componente afetado (`proxy`, `windivert`, `c2api`, `c2web`, `storage`, `telegram`, etc.);
   - Versão/commit e passos reproduzíveis (ou PoC);
   - Impacto estimado e sugestão de mitigação, se disponível.

---

## Boas Práticas Obrigatórias para Produção

- **Transporte Protegido para o Control Plane (`oni-c2`)**: Nunca exponha o Control Plane diretamente em HTTP plano fora de `127.0.0.1` ou redes confiáveis. Publique atrás de proxy reverso com HTTPS (Caddy, Nginx, Traefik) ou sobre túnel VPN, usando `C2_BIND_ADDR=127.0.0.1`.
- **Segregação e Rotação de Tokens**: Defina `C2_AGENT_TOKEN` e `C2_ADMIN_TOKEN` sempre distintos e com alta entropia (`openssl rand -hex 32`).
- **Root CA e Banco Local do Agente**: A flag `--gen-ca` destina-se apenas a laboratório/desenvolvimento. Em produção, emita a Root CA dedicada fora do endpoint e restrinja ACLs do arquivo `ca.key` e `agent-state.db` apenas para `SYSTEM` e `Administrators`.
- **Modo Transparente (`WinDivert`)**: Mantenha `WinDivert.dll` e `WinDivert64.sys` no mesmo diretório protegido do binário `oni-agent.exe` (carregamento absoluto via diretório do executável) e bloqueie acesso externo às portas locais de redirecionamento (`18080`/`18443`) no firewall do host.
