# AGENTS.md — Diretrizes Obrigatórias de Desenvolvimento (Agente Endpoint DLP / Local SWG em Go)

Este arquivo define regras obrigatórias para todos os agentes de IA e colaboradores que atuarem neste repositório. **Leia e siga todas as diretrizes abaixo antes de projetar, criar ou modificar qualquer código.**

---

## 1. Perfil do Autor e Modo Didático Obrigatório em Go

O mantenedor deste projeto tem base sólida em **programação, redes e cibersegurança**, mas está **aprendendo Go (Golang)** ao longo deste desenvolvimento.

Portanto, em toda entrega de código ou explicação técnica:

1. **Explicação Didática de Conceitos de Go**:
   Sempre que introduzir pela primeira vez (ou aplicar em um contexto crítico) um conceito idiomático de Go, explique de forma clara, objetiva e prática **o que é**, **como funciona** e **por que esse padrão foi escolhido**. Isso inclui obrigatoriamente:
   - **Goroutines** (`go func()`) e modelo de concorrência leve.
   - **Channels** (`chan`, buffered/unbuffered, `select`) e comunicação segura entre goroutines.
   - **Interfaces implícitas** (satisfação estrutural sem palavra-chave `implements` e seu papel na inversão de dependência do DDD).
   - **Ponteiros** (`*T`, `&x`, passagem por valor vs. referência e impacto em memória/mutabilidade).
   - **`defer`** (execução garantida ao sair da função, como fechamento de conexões, arquivos e liberação de locks).
   - **Structs, métodos com receivers** (`(s *Struct)` vs. `(s Struct)`) e composição em vez de herança.
   - **Slices** (estrutura interna, alocação, `make`, `append` e cuidado com mutação compartilhada).
   - **Sincronização de concorrência** (`sync.RWMutex`, `RLock`/`RUnlock` vs. `Lock`/`Unlock`, `sync/atomic`, prevenção de race conditions).
   - **Tratamento explícito de erros** (`if err != nil`, wrapping com `fmt.Errorf("...: %w", err)` e erros sentinela).
   - **Streams de I/O** (`io.Reader`, `io.ReadCloser`, `io.NopCloser`, `bytes.NewBuffer`) — especialmente na leitura e restauração do `r.Body`.
   - **`context.Context`** para cancelamento, timeouts e encerramento gracioso (*graceful shutdown*).

2. **Código Comentado em Pontos Críticos**:
   - Comente explicitamente trechos críticos de **rede**, **TLS/MITM**, **manipulação e restauração de streams HTTP**, **concorrência/locks**, **interceptação transparente (WinDivert / prevenção de loop por PID)** e **ciclo de vida do Serviço do Windows**.
   - Os comentários devem explicar o **porquê** de segurança, performance ou concorrência, e não apenas repetir a sintaxe da linha.

3. **Passos Verificáveis ao Final de Cada Tarefa ou Fase**:
   - Ao concluir qualquer fase ou tarefa implementada, forneça **comandos exatos e copiáveis** de:
     - Compilação (inclusive cross-compilation Linux → Windows com `GOOS=windows GOARCH=amd64`, quando aplicável);
     - Execução dos testes automatizados (incluindo detecção de corrida de dados com `-race` quando suportado);
     - Execução manual do binário;
     - Validação ponta a ponta (ex.: comandos `curl`, testes de bloqueio `403 Forbidden`, bypass TLS, `alert_only`, Fail-Open).

---

## 2. Arquitetura DDD Obrigatória e Regra de Dependência

O projeto segue rigorosamente **Domain-Driven Design (DDD)** com **Inversão de Dependência**. Toda vez que criar novas pastas ou arquivos, **explique brevemente em qual camada do DDD o arquivo se encaixa e por que a dependência aponta naquela direção**.

### Camadas e Direção das Dependências

```text
cmd / interfaces  ──▶  application  ──▶  domain  ◀──  infrastructure
```

- **`internal/domain` (Domínio — Núcleo Puro)**:
  - Contém: Entidades, Value Objects, Regras de Negócio (Política de Segurança, Regras de Regex pré-compiladas, Contexto e Decisão de Inspeção, Evento de Alerta, Mascaramento de Segredos) e **Interfaces** de repositórios/serviços (portas de saída).
  - **Restrição rígida**: **ZERO** dependências de frameworks, bibliotecas de terceiros, HTTP/proxy concreto, WinDivert, Telegram ou APIs do Windows. Apenas a biblioteca padrão do Go estritamente necessária ao domínio (ex.: `regexp`, `time`, `errors`, `strings`).

- **`internal/application` (Aplicação — Casos de Uso)**:
  - Contém: Orquestração dos casos de uso (ex.: `InspectRequest`, `SyncPolicy`, `DispatchAlert`).
  - **Restrição rígida**: Depende apenas de `internal/domain` (e interfaces definidas no domínio). Não conhece detalhes de `goproxy`, WinDivert, Telegram ou Windows Service.

- **`internal/infrastructure` (Infraestrutura — Adaptadores Concretos)**:
  - Contém: Implementações concretas das interfaces do domínio e adaptadores externos:
    - Motor de Proxy MITM (`goproxy` ou nativo com emissão dinâmica de certificados via Root CA);
    - Redirecionador Transparente (`WinDivert`, DNAT/SNAT local, filtragem por PID);
    - Cliente HTTP / Sync para o Plano de Controle (C2) e cliente do Bot do Telegram;
    - Repositório/Cache em memória *thread-safe* (`sync.RWMutex`);
    - Integração com Serviço do Windows (`golang.org/x/sys/windows/svc`).
  - **Direção da dependência**: Depende de `internal/domain` (e opcionalmente invoca casos de uso de `internal/application` no caso de adaptadores de entrada como o Proxy). Em Go, as interfaces implícitas permitem que `infrastructure` implemente contratos do `domain` sem o `domain` conhecer `infrastructure`.

- **`cmd/` (Interfaces / Ponto de Entrada e Bootstrap)**:
  - Ex.: `cmd/agent/main.go` (e, na Fase 2, o ponto de entrada do servidor C2, ex.: `cmd/c2/main.go`).
  - Responsável exclusivamente por carregar configuração, realizar a **injeção de dependências** (conectar implementações de `infrastructure` nos casos de uso de `application`) e gerenciar o ciclo de vida do processo/serviço.

---

## 3. Princípios Arquiteturais Invioláveis

1. **Separação Estrita entre Plano de Dados e Plano de Controle (Decisão 100% Local)**:
   - O caminho crítico de inspeção de requisições (**Data Plane**) **NUNCA** pode fazer chamadas de rede síncronas ao C2 ou ao Telegram.
   - Políticas são sincronizadas de forma **assíncrona** em background, com regexes **pré-compiladas** antes da troca atômica no cache em memória (`sync.RWMutex`).
   - Se o C2 ficar offline ou retornar política inválida, o agente continua operando com a última política válida em cache.
   - Alertas (`block` e `alert_only`) são despachados de forma **assíncrona** (goroutine/worker com fila limitada), sem bloquear a navegação do usuário.

2. **Contrato da Política de Segurança**:
   - Campos: `version`, `mode`, `monitored_domains` (vazia = inspeciona tudo fora de bypass), `bypass_tls_domains` (precedência máxima; tunela sem quebrar TLS) e `regex_rules` (`id`, `pattern`, `action`: `block` | `alert_only`).
   - Ação `block` interrompe o envio e retorna `403 Forbidden`.
   - Ação `alert_only` permite o envio íntegro e notifica o SOC.
   - Dados sensíveis nos alertas devem ser **sempre mascarados** antes do envio.

3. **Inspeção TLS e Restauração Obrigatória do Stream**:
   - Certificados dinâmicos assinados pela Root CA própria (`ca.crt` e `ca.key`).
   - Sempre que `r.Body` for lido para inspeção em requisições permitidas ou `alert_only`, o stream **deve ser restaurado** (`io.NopCloser(bytes.NewBuffer(bodyBytes))`) com limite seguro de leitura para evitar exaustão de memória e corrupção do envio ao destino.

4. **Interceptação Transparente Segura (Windows / WinDivert)**:
   - Captura tráfego TCP de saída nas portas 80 e 443 com redirecionamento local (ex.: `127.0.0.1:8080`).
   - **Prevenção de Loop Infinito (Crítico)**: Tráfego originado pelo PID do próprio processo do agente deve ser obrigatoriamente ignorado.
   - **Fail-Open**: Encerramento normal ou falha abrupta do agente deve restaurar imediatamente o fluxo normal de rede da máquina.

5. **Operação como Serviço do Windows**:
   - Suporte a execução interativa (para desenvolvimento/testes) e como Windows Service rodando como `SYSTEM` (`golang.org/x/sys/windows/svc`), acompanhado de scripts automatizados de instalação/desinstalação do serviço e da Root CA.

---

## 4. Plano de Entrega Incremental (4 Fases)

O desenvolvimento deve avançar estritamente uma fase por vez, validando cada fase antes de iniciar a seguinte:

- **Fase 1 — Core DDD + Proxy MITM Explícito**: Estrutura DDD, motor de políticas/regex (JSON local/mock), proxy MITM em `127.0.0.1:8080`, restauração de stream, bypass TLS e validação manual com navegador/`curl`.
- **Fase 2 — Plano de Controle (C2) + Telemetria Assíncrona**: API de gestão de políticas + integração com Bot do Telegram para alertas mascarados, sync assíncrono em background e resiliência offline.
- **Fase 3 — Interceptação Transparente com WinDivert**: Redirecionamento transparente de portas 80/443 no Windows, prevenção de loop por PID e garantia de Fail-Open.
- **Fase 4 — Empacotamento como Serviço do Windows**: Integração com `golang.org/x/sys/windows/svc` e scripts de provisionamento do serviço e da Root CA corporativa.
