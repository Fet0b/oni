# Phase 0 Research: Agente Endpoint DLP / Local SWG em Go (Windows)

**Feature**: `001-endpoint-dlp-swg` | **Date**: 2026-12-06

Este documento consolida as decisões técnicas de arquitetura, bibliotecas, concorrência e integração de sistema operacional necessárias para implementar as 4 fases descritas em [spec.md](./spec.md) respeitando rigorosamente o [AGENTS.md](../../AGENTS.md).

---

## 1. Versão do Go, Estratégia de Build e Cross-Compilation (Linux → Windows)

- **Decision**: Utilizar **Go 1.22+** (com roteamento aprimorado em `net/http`, logging estruturado em `log/slog` e biblioteca padrão criptográfica `crypto/tls` + `crypto/x509`) com compilação pura em Go (`CGO_ENABLED=0`) em todas as 4 fases, usando *build tags* (`//go:build windows` e `//go:build !windows`) para isolar integrações exclusivas do Windows (WinDivert, WTSAPI32 e Windows Service).
- **Rationale**:
  - Permite desenvolver, testar (`go test -race ./...`) e gerar o binário final Windows (`GOOS=windows GOARCH=amd64 go build`) diretamente de ambiente Linux ou Windows sem exigir compilador C (MinGW-w64).
  - Carregar `WinDivert.dll` e `wtsapi32.dll` dinamicamente via `golang.org/x/sys/windows.NewLazyDLL` elimina a dependência de CGO e mantém o binário único leve e portátil (acompanhado apenas de `WinDivert.dll` e `WinDivert64.sys` no diretório de implantação da Fase 3).
- **Alternatives considered**:
  - *Bindings CGO para WinDivert*: exige toolchain C/MinGW para cross-compilation, aumenta complexidade de build e dificulta testes locais em Linux.
  - *Windows Filtering Platform (WFP) Callout Driver*: exige assinatura digital de driver de kernel (EV Code Signing), fora de escopo para desenvolvimento ágil.

---

## 2. Motor de Proxy MITM e Restauração de Stream com Fail-Open Parcial (2 MB)

- **Decision**: Implementar o motor de Proxy MITM diretamente sobre a biblioteca padrão do Go (`net`, `net/http`, `bufio`, `crypto/tls`, `crypto/x509`), com um gerador/cache dinâmico de certificados assinados pela Root CA (`ca.crt`/`ca.key`) protegido por `sync.RWMutex`.
- **Rationale**:
  - **Reuso entre Fase 1 (Explícito) e Fase 3 (Transparente)**: o modo explícito usa `CONNECT host:443` enquanto o modo transparente recebe conexões TCP diretas e extrai o domínio via **SNI** (*Server Name Indication*) no `ClientHello` TLS ou cabeçalho `Host` em HTTP. Construir sobre a stdlib permite que ambos os modos compartilhem 100% do mesmo núcleo (`CertAuthority`, `BypassMatcher` e caso de uso `InspectRequest`).
  - **Controle exato do streaming de corpo (`FR-009`, `FR-020`)**: para respeitar o limite configurável de 2 MB com *fail-open* parcial, lemos até `maxInspectBytes` via `io.LimitReader(r.Body, maxInspectBytes)`. Se a requisição for permitida (`allow` ou `alert_only`), restauramos o stream sem perder nenhum byte usando `io.NopCloser(io.MultiReader(bytes.NewReader(inspectedBytes), remainingBody))` (preservando o `Close()` do corpo original).
  - **Valor didático (`AGENTS.md`)**: expõe claramente `net.Conn`, `io.ReadCloser`, `io.MultiReader`, `defer` e goroutines sem abstrações opacas de frameworks.
- **Alternatives considered**:
  - `github.com/elazarl/goproxy`: excelente para proxy explícito puro, porém menos flexível para acoplar interceptação transparente baseada em SNI (Fase 3) e streaming parcial com `io.MultiReader`, além de adicionar dependência externa ao caminho crítico.

---

## 3. Arquitetura de Monolito Modular para o Plano de Controle (C2), PostgreSQL e Cache Write-Through

- **Decision**: Estruturar o repositório como um **Monolito Modular DDD** contendo dois binários (`cmd/agent` e `cmd/c2`) que compartilham o domínio puro (`internal/domain`). No `cmd/c2`, a **API Web REST** (pronta para futura plataforma web no navegador) e o **Bot do Telegram** são dois adaptadores de entrada independentes que invocam exatamente os **mesmos casos de uso** em `internal/application`, enquanto a persistência central de **alertas/logs de auditoria** e **versões de políticas** utiliza **PostgreSQL 16+** via driver Go puro **`github.com/jackc/pgx/v5/pgxpool`** (`CGO_ENABLED=0`), com migrations SQL versionadas embutidas no binário via `embed.FS`.
- **Rationale**:
  - **Logs Centralizados + Auditoria Corporativa**: PostgreSQL provê armazenamento relacional ACID, índices B-Tree/GIN (`JSONB` para `rule_ids`), paginação e filtros nativos (`hostname`, `username`, `action`, intervalo de tempo) prontos para dashboards SOC/SIEM e futura plataforma web.
  - **Idempotência Ponta a Ponta (`ON CONFLICT (id) DO NOTHING`)**: Como o agente usa fila *store-and-forward* com reenvio automático em caso de queda de conexão ou timeout HTTP, o C2 grava cada alerta usando o `id` único gerado na estação como chave primária. Se o C2 já havia gravado o alerta antes da queda da resposta TCP, a duplicata é absorvida silenciosamente sem gerar alerta repetido no Telegram nem linha duplicada no banco, retornando `202 Accepted` para o agente limpar seu disco local.
  - **Cache de Leitura *Write-Through* em Memória (`CachedPolicyStore`)**: Leituras frequentes dos agentes (`GET /api/v1/policy` a cada 60s) são servidas 100% da RAM (`sync.RWMutex`, JSON pré-serializado + `ETag = policy.Version` → `304 Not Modified`), poupando o PostgreSQL de *polling* repetitivo. Escritas do SOC (`PUT /api/v1/policy` ou comandos Telegram) gravam transacionalmente no PostgreSQL (mantendo histórico de auditoria em `policies`) e atualizam o cache em RAM imediatamente.
- **Alternatives considered**:
  - *Persistência em arquivo JSON no C2*: insuficiente para retenção centralizada, consultas filtradas concorrentes por múltiplos analistas do SOC e auditoria histórica.
  - `database/sql` + `lib/pq`: `lib/pq` está em modo de manutenção; `pgx/v5` é o padrão moderno da comunidade Go, 100% Go puro (`CGO_ENABLED=0`), com pool concorrente nativo (`pgxpool`) e suporte de primeira classe a tipos nativos do PostgreSQL (`TIMESTAMPTZ`, `TEXT[]` / `JSONB`).

---

## 3.1 Fila Offline Transacional Store-and-Forward no Agente (`bbolt` em Go Puro)

- **Decision**: Adotar **`go.etcd.io/bbolt`** (fork oficial mantido pelo projeto etcd do BoltDB, 100% Go puro, zero CGO) na camada `internal/infrastructure/storage/bbolt_spool.go` do agente Windows, operando com dois *buckets* transacionais no arquivo local `agent-state.db`:
  1. **`alerts_outbox` (Fila FIFO Store-and-Forward)**:
     - **Data Plane 100% livre de I/O de disco**: O caso de uso `InspectRequest` continua empurrando o `SecurityAlert` em um canal em memória não-bloqueante (`chan SecurityAlert` com buffer, ex.: 256).
     - **Persistência Transacional + Envio + Limpeza (`DELETE` pós-`202`)**: Uma goroutine *ingestor/sender* drena o canal em memória, grava o alerta no bucket `alerts_outbox` usando chave sequencial `uint64` em Big-Endian (`db.Update` com `b.NextSequence()`) + teto máximo configurável (padrão `10.000` alertas em disco; se cheio, remove a chave mais antiga do cursor para proteger o disco da estação).
     - Um loop despachante lê em lotes ordenados (FIFO via `Bucket.Cursor()`), envia `POST /api/v1/alerts` ao C2 e, **somente ao receber confirmação `202 Accepted`**, executa `DELETE` da chave no `bbolt`, mantendo o banco enxuto em regime normal. Se o C2 estiver offline por horas ou a máquina reiniciar, os alertas permanecem íntegros em disco e são reenviados com *exponential backoff* + *jitter* assim que o C2 voltar.
  2. **`policy_cache` (Última Política Válida Persistida)**:
     - Sempre que o `SyncPolicy` recebe uma nova versão válida do C2, além de atualizar o `MemoryPolicyRepository` em RAM, salva o JSON validado na chave `active_policy` do `bbolt`. Se a estação Windows reiniciar enquanto a VPN/C2 estiver fora do ar, o agente carrega imediatamente a última política corporativa sincronizada antes de cair para o JSON estático de bootstrap.
- **Rationale**:
  - **Zero CGO e Binário Enxuto**: Mantém `CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build` rápido e adiciona menos de ~1.5 MB ao binário, com garantias ACID completas (B+Tree *copy-on-write* + `mmap`, imune a corrupção em desligamento abrupto da estação).
  - **Valor Didático em Go**: Excelente para ensinar transações embutidas (`db.Update` vs `db.View`), serialização binária `encoding/binary.BigEndian` para ordenação lexicográfica de chaves e desacoplamento entre canal em RAM e *spool* persistente.
- **Alternatives considered**:
  - `modernc.org/sqlite` (SQLite transpilado para Go puro): excelente quando há queries SQL relacionais complexas locais, mas para uma fila FIFO chave-valor + 1 registro de política adiciona ~15–20 MB ao executável do agente e aumenta consideravelmente o tempo de compilação cruzada.
  - *Fila puramente em RAM (`chan` sem disco)*: perde todos os alertas se o C2 ficar horas inacessível acima do buffer de RAM ou se o Windows reiniciar antes da reconexão.

---

## 4. Integração com Bot do Telegram (Alertas + Comandos Básicos do SOC)

- **Decision**: Integrar diretamente com a **Telegram Bot API** via `net/http` padrão (HTTPS):
  - `POST /sendMessage` para entrega assíncrona de alertas formatados com segredos mascarados (4 primeiros caracteres + `*`, ou `****` se `<= 4`).
  - Long-polling (`GET /getUpdates`) em goroutine dedicada no C2 para receber comandos administrativos básicos do SOC (`/status`, `/policy`, `/mode <block|alert_only>`, `/add_domain`, `/remove_domain`, `/add_rule`, `/remove_rule`), validando estritamente `chat.id` contra uma *allowlist* configurada.
- **Rationale**: Zero dependências de terceiros, controle total sobre timeouts (`context.Context`), *rate limiting* e encerramento gracioso.
- **Alternatives considered**:
  - Bibliotecas de terceiros (`go-telegram-bot-api`): desnecessárias para 2 endpoints HTTP simples e aumentam a superfície de dependências.

---

## 5. Interceptação Transparente no Windows (WinDivert), Prevenção de Loop e Fail-Open

- **Decision**: Na Fase 3, utilizar dois *handles* do WinDivert 2.2+ em `internal/infrastructure/windivert` (`//go:build windows`):
  1. **`WINDIVERT_LAYER_FLOW`**: monitora eventos `FLOW_ESTABLISHED` e `FLOW_DELETED` de conexões TCP de saída nas portas 80 e 443, mantendo em memória um mapa seguro (`sync.RWMutex`) de chave `(LocalIP, LocalPort, RemoteIP, RemotePort) → PID`.
  2. **`WINDIVERT_LAYER_NETWORK`**: intercepta pacotes TCP outbound (`outbound && tcp && (tcp.DstPort == 80 || tcp.DstPort == 443)`):
     - Consulta o PID do fluxo; se `PID == uint32(os.Getpid())`, reinjeta o pacote inalterado (elimina 100% o risco de loop infinito para conexões upstream, C2 e Telegram).
     - Caso contrário, grava o destino original `(RemoteIP, RemotePort)` em uma tabela NAT indexada pela porta efêmera local do cliente, aplica **DNAT** para o listener transparente do proxy (`127.0.0.1:18080` ou `127.0.0.1:18443`), recalcula checksums (`WinDivertHelperCalcChecksums`) e reinjeta o pacote.
     - Nos pacotes de retorno do proxy local para o cliente, aplica **SNAT** restaurando o IP/porta originais do servidor remoto.
  3. **Fail-Open**: o desvio de pacotes existe apenas enquanto o *handle* WinDivert estiver aberto pelo processo. Em caso de `Ctrl+C`, parada de serviço ou crash abrupto, o kernel do Windows fecha o *handle* automaticamente e o tráfego retoma o fluxo direto em < 3 segundos.
- **Alternatives considered**:
  - *Alterar proxy do registro do Windows (WinINET)*: trivialmente contornável por apps que ignoram proxy do sistema (CLI, Python, `curl`, navegadores alternativos) e não protege tráfego transparente.

---

## 6. Serviço do Windows e Resolução do Usuário Corporativo (AD / Sessão Ativa)

- **Decision**:
  - Ciclo de vida via `golang.org/x/sys/windows/svc`: no startup, `svc.IsWindowsService()` decide se executa sob o Service Control Manager (SCM) do Windows ou em modo interativo no terminal (facilitando depuração).
  - Resolução de `username` para alertas (`FR-014`): em Windows (`//go:build windows`), consultar `WTSGetActiveConsoleSessionId` + `WTSQuerySessionInformationW` (`WTSDomainName` e `WTSUserName`) na `wtsapi32.dll` para obter `DOMÍNIO\usuário` (compatível com enriquecimento futuro via LDAP/AD no C2), com fallback automático para `SYSTEM` se não houver sessão interativa ativa.
- **Rationale**: Evita o problema clássico de serviços `LocalSystem` reportarem sempre `NT AUTHORITY\SYSTEM` nos alertas do SOC, sem exigir a complexidade frágil de abrir tokens de processo por PID em cada conexão.
- **Alternatives considered**:
  - `os/user.Current()` puro: retorna `SYSTEM` quando rodando como serviço, inutilizando a atribuição de usuário para o SOC.
