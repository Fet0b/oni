# Feature Specification: Agente Endpoint DLP e Local Secure Web Gateway (Windows)

**Feature Branch**: `001-endpoint-dlp-swg`

**Created**: 2026-12-06

**Status**: Draft

**Input**: User description: "Agente de segurança corporativo para Windows rodando como serviço de sistema que atua como Endpoint DLP / Local SWG, interceptando transparentemente tráfego web de saída (portas 80 e 443), realizando inspeção TLS autorizada com Root CA própria, analisando URL, cabeçalhos e corpo contra regras de regex com decisão 100% local (bloqueio 403 Forbidden ou alerta), sincronização assíncrona de políticas e telemetria via Plano de Controle (API Web / Bot Telegram), prevenção de loop por PID, fail-open e entrega incremental em 4 fases."

## Clarifications

### Session 2026-12-06

- Q: Como os agentes nas estações Windows e os analistas do SOC devem se autenticar ao se comunicar com a API do Plano de Controle (C2)? → A: Tokens Bearer estáticos distintos (um token de agente para leitura de política e envio de alertas, e um token administrativo do SOC para alteração de políticas).
- Q: Qual deve ser o papel do Bot do Telegram no Plano de Controle? → A: Opção B — Alertas mascarados + comandos administrativos básicos do SOC (ver política, alterar modo, adicionar/remover domínio ou regra) restritos a `chat_id`(s) autorizados, mantendo a API Web completa em módulo dedicado (pronta para consumo por uma futura plataforma web) e cache de leitura em memória no C2.
- Q: Quando uma requisição enviada a um domínio monitorado tiver um corpo maior que o limite máximo de inspeção configurado, como o agente deve se comportar? → A: Opção A — Inspecionar os primeiros N bytes até o limite configurável (padrão de 2 MB) e, se não houver bloqueio, encaminhar o corpo completo em streaming (prefixo lido + restante do fluxo) em modo fail-open parcial.
- Q: Qual padrão de mascaramento deve ser aplicado aos dados sensíveis antes de enviar o trecho no alerta ao SOC/Telegram? → A: Opção B — Exibir apenas os 4 primeiros caracteres e mascarar todo o restante com `*` (ex.: `AKIA****************`); valores com 4 caracteres ou menos devem ser totalmente substituídos por `****`.
- Q: Quando o agente rodar como Serviço do Windows sob a conta `SYSTEM`, como ele deve preencher o campo `username` nos alertas enviados ao SOC? → A: Opção A — Resolver o usuário logado na sessão interativa ativa do Windows (preservando o identificador corporativo de domínio/AD, como `DOMÍNIO\usuário`, quando disponível, com fallback para `SYSTEM` sem sessão ativa) para permitir correlação e enriquecimento futuro via LDAP/AD no Plano de Controle.
- Q: Onde centralizar os alertas/logs e políticas no Plano de Controle (C2) e como garantir entrega sem perda caso a estação fique horas offline? → A: Centralizar alertas/logs de auditoria e versões de política em banco relacional centralizado no C2 (mantendo cache *write-through* em memória na frente da leitura de política e ingestão idempotente por `id` de alerta), e utilizar fila transacional embarcada local (*store-and-forward*) na estação Windows que persiste alertas pendentes offline, reenvia quando o C2 retornar, remove do disco imediatamente após confirmação (`202 Accepted`) e persiste localmente a última política válida sincronizada.

### Session 2026-12-08

- Q: Quando o serviço Windows do Oni encerrar inesperadamente por erro ou falha, o Windows deve reiniciá-lo automaticamente ou mantê-lo parado em modo Fail-Open? → A: Opção A — Reinício automático escalonado pelo Windows SCM (5s / 10s / 30s, incluindo saídas com erro não-zero) mantendo Fail-Open durante o reinício.
- Q: Ao executar a desinstalação do agente na estação Windows, a Root CA corporativa deve permanecer instalada por padrão ou ser removida automaticamente do repositório confiável? → A: Perguntar ao administrador durante a desinstalação interativa (mantendo suporte a opção explícita para execução automatizada/não-interativa).
- Q: Quando o agente rodar em segundo plano como Serviço do Windows (sem terminal), onde os logs operacionais devem ser gravados? → A: Opção A — Arquivo de log estruturado local em diretório protegido (`%ProgramData%\Oni\logs\oni-agent.log`), mantendo `stdout` apenas no modo interativo.
- Q: Se a estação Windows estiver sendo usada apenas via área de trabalho remota (RDP) sem sessão física no console ativo, como o campo `username` dos alertas deve ser preenchido? → A: Opção A — Consultar apenas a sessão interativa de console ativa e usar fallback `SYSTEM` quando não houver console ativo (multi-RDP fora do escopo inicial).
- Q: Para evitar crescimento ilimitado do arquivo de log local do serviço (`%ProgramData%\Oni\logs\oni-agent.log`) em estações rodando 24/7, quem deve controlar a rotação e retenção desse arquivo? → A: Opção A — O próprio agente rotaciona o arquivo de log por tamanho (limite de 10 MB por arquivo, mantendo até 3 arquivos rotacionados).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Inspeção Local de Tráfego Web e Bloqueio DLP via Proxy Explícito (Priority: P1)

Um administrador de segurança implanta o agente em uma estação Windows com uma política local configurada e a Autoridade Certificadora Raiz (Root CA) corporativa instalada no repositório confiável do sistema. Quando o navegador ou cliente web é apontado para o proxy local do agente, toda requisição HTTP e HTTPS passa por avaliação local em tempo real: destinos configurados para bypass TLS são tunelados sem quebra de criptografia; destinos monitorados têm URL, cabeçalhos e corpo analisados contra padrões de dados sensíveis. Requisições que violam regras de bloqueio são interrompidas com resposta `403 Forbidden`, enquanto requisições permitidas ou em modo somente alerta chegam intactas ao servidor de destino, preservando integralmente o conteúdo enviado.

**Why this priority**: Representa o núcleo funcional de prevenção contra perda de dados (DLP). Permite validar de forma isolada a inspeção criptografada, o motor de regras, o bloqueio local e a integridade do tráfego permitido antes de introduzir integrações remotas ou redirecionamento em nível de rede.

**Independent Test**: Pode ser testado integralmente carregando um arquivo de política local, configurando um cliente web (navegador ou ferramenta de linha de comando) para usar o proxy local e enviando requisições HTTP e HTTPS contendo dados sensíveis simulados e dados comuns para domínios monitorados, não monitorados e em bypass TLS.

**Acceptance Scenarios**:

1. **Given** uma política ativa com regra de ação `block` para credenciais sensíveis e a Root CA instalada como confiável na estação, **When** um usuário envia uma requisição HTTPS para um domínio monitorado contendo essa credencial na URL, em um cabeçalho ou no corpo, **Then** o agente bloqueia imediatamente a requisição sem encaminhá-la ao destino e retorna uma resposta HTTP `403 Forbidden` informando o bloqueio por política corporativa.
2. **Given** uma política ativa com regra de ação `alert_only`, **When** um usuário envia uma requisição contendo o padrão configurado para um domínio monitorado, **Then** o agente encaminha a requisição completa e intacta (incluindo o corpo original) ao servidor de destino e registra o evento de alerta para notificação.
3. **Given** um domínio listado em `bypass_tls_domains` (inclusive por correspondência de subdomínio curinga), **When** uma aplicação estabelece conexão HTTPS para esse domínio, **Then** o agente tunela a conexão sem interceptar ou substituir o certificado TLS do servidor de destino.
4. **Given** uma política com lista `monitored_domains` preenchida, **When** o usuário acessa um domínio fora dessa lista (e não listado em bypass), **Then** o tráfego é encaminhado normalmente sem bloqueio pelas regras DLP.
5. **Given** uma política com `monitored_domains` vazia, **When** o usuário acessa qualquer domínio que não esteja em `bypass_tls_domains`, **Then** o agente inspeciona a requisição contra todas as regras ativas.

---

### User Story 2 - Gestão Remota de Políticas e Telemetria Assíncrona para o SOC (Priority: P2)

A equipe do SOC (Security Operations Center) mantém e publica atualizações de políticas de segurança (domínios monitorados, domínios em bypass, modo global e regras de detecção) por meio de um Plano de Controle centralizado com interface web e/ou canal no Telegram. O agente sincroniza novas versões da política periodicamente em segundo plano e aplica as alterações em memória sem interromper conexões ativas. Sempre que uma regra de bloqueio ou alerta é acionada, o agente envia uma notificação assíncrona ao SOC contendo usuário, nome da estação, URL acessada, regra acionada, ação aplicada e trecho mascarado do dado sensível — sem bloquear ou adicionar espera síncrona à navegação do usuário. Caso o Plano de Controle fique inacessível, o agente continua protegendo a estação usando a última política válida em cache.

**Why this priority**: Viabiliza operação corporativa centralizada, resposta rápida a novos padrões de vazamento e visibilidade de incidentes em tempo real pelo SOC, preservando a autonomia e baixa latência na ponta.

**Independent Test**: Pode ser testado publicando uma nova versão de política no Plano de Controle, confirmando que o agente adota a nova regra no ciclo de sincronização, acionando um evento de violação para verificar o recebimento do alerta mascarado no SOC/Telegram e simulando indisponibilidade do Plano de Controle para confirmar que a inspeção local permanece operacional sem degradação.

**Acceptance Scenarios**:

1. **Given** o agente em execução conectado ao Plano de Controle, **When** o SOC publica uma nova versão de política com uma nova regra de detecção, **Then** o agente obtém a atualização de forma assíncrona, valida os padrões e passa a aplicar a nova versão localmente sem reiniciar nem interromper a navegação.
2. **Given** o agente com uma política válida já sincronizada, **When** o Plano de Controle fica fora do ar ou inacessível, **Then** o agente continua inspecionando e bloqueando tráfego normalmente usando a última política válida em memória, sem travar ou atrasar as requisições do usuário.
3. **Given** uma requisição que aciona uma regra `block` ou `alert_only`, **When** o motor local conclui a decisão, **Then** a resposta ao usuário (`403 Forbidden` ou encaminhamento) ocorre imediatamente sem aguardar o envio da telemetria, e um alerta assíncrono contendo usuário, hostname, URL, identificador da regra e trecho mascarado é entregue ao SOC/Telegram.
4. **Given** uma política publicada pelo Plano de Controle com sintaxe inválida ou expressão regular malformada, **When** o agente tenta sincronizá-la, **Then** a atualização inválida é rejeitada com registro de erro e a última política válida permanece ativa em operação.
5. **Given** o agente operando enquanto o Plano de Controle está offline por horas (inclusive com reinício da estação nesse período), **When** violações DLP ocorrem na estação e posteriormente o Plano de Controle volta ao ar, **Then** todos os alertas pendentes gravados na fila local *store-and-forward* são reenviados garantidamente ao C2 sem duplicação, sendo apagados do banco local logo após confirmação (`202 Accepted`).

---

### User Story 3 - Interceptação Transparente de Tráfego Web sem Configuração de Proxy (Priority: P3)

Um colaborador utiliza navegadores, terminais ou aplicativos corporativos na estação Windows sem nenhuma configuração manual de proxy. O agente intercepta transparentemente todo o tráfego web TCP de saída destinado às portas padrão 80 e 443 e o direciona ao motor de inspeção local. Para evitar loops de rede, o tráfego gerado pelo próprio processo do agente (como conexões encaminhadas aos destinos finais, sincronização de políticas e envio de alertas) é identificado e excluído da interceptação. Se o agente falhar ou for encerrado, o redirecionamento é desfeito automaticamente e o tráfego da máquina volta a fluir diretamente para a internet (fail-open).

**Why this priority**: Elimina a dependência de configuração manual de proxy nos aplicativos e impede bypass trivial por parte do usuário ou de ferramentas que ignoram o proxy do sistema.

**Independent Test**: Pode ser testado em uma estação Windows sem proxy configurado no sistema ou no navegador, realizando requisições HTTP e HTTPS a partir de diferentes clientes, verificando que bloqueios e bypass funcionam automaticamente e confirmando que, ao encerrar o agente, o acesso à internet continua funcionando normalmente sem intervenção manual.

**Acceptance Scenarios**:

1. **Given** o agente ativo em modo transparente em uma estação Windows sem proxy configurado, **When** qualquer aplicação envia tráfego TCP de saída para a porta 80 ou 443, **Then** o tráfego é interceptado transparentemente e submetido às mesmas regras de inspeção, bloqueio e bypass TLS da User Story 1.
2. **Given** o agente em modo transparente encaminhando requisições permitidas ao destino final ou comunicando-se com o Plano de Controle, **When** esses pacotes de saída são gerados pelo próprio processo do agente, **Then** eles são ignorados pelo mecanismo de interceptação, evitando qualquer loop infinito de redirecionamento.
3. **Given** o agente em operação transparente, **When** o processo do agente é encerrado abruptamente ou falha, **Then** o tráfego de rede da estação retorna imediatamente ao roteamento direto sem deixar a máquina sem conectividade web (fail-open).

---

### User Story 4 - Operação Persistente como Serviço do Windows e Provisionamento (Priority: P4)

Um administrador de TI executa o procedimento automatizado de instalação na estação Windows para instalar a Root CA corporativa no repositório de autoridades confiáveis da máquina e registrar o agente como um serviço de sistema com inicialização automática. Após a instalação ou reinicialização do sistema operacional, o agente inicia automaticamente em segundo plano sob privilégios de sistema, protegendo todos os usuários da estação e impedindo que usuários padrão sem privilégios administrativos interrompam o processo facilmente.

**Why this priority**: Torna a solução pronta para implantação corporativa contínua, garantindo persistência após reinicializações e resistência básica contra desativação por usuários finais.

**Independent Test**: Pode ser testado executando o fluxo de instalação em uma estação Windows, reiniciando o computador, verificando o início automático do serviço e a confiança da Root CA, tentando parar o serviço com uma conta de usuário padrão (deve ser negado) e validando a remoção limpa com privilégio administrativo.

**Acceptance Scenarios**:

1. **Given** um administrador com privilégios elevados em uma estação Windows, **When** executa o provisionamento da Root CA e do serviço do agente, **Then** a Root CA é instalada no repositório confiável da máquina e o serviço é registrado e iniciado em segundo plano.
2. **Given** o serviço instalado com inicialização automática, **When** a estação Windows é reiniciada, **Then** o agente inicia automaticamente antes ou durante o logon do usuário e passa a inspecionar o tráfego sem intervenção manual.
3. **Given** o agente rodando como serviço de sistema, **When** um usuário padrão (sem privilégios administrativos) tenta parar ou encerrar o serviço, **Then** o sistema operacional recusa a operação e o agente permanece ativo.

---

### Edge Cases

- **Múltiplas regras acionadas na mesma requisição**: Se uma requisição corresponder simultaneamente a uma regra `alert_only` e a uma regra `block`, a decisão final deve ser a mais restritiva (`block`), registrando/notificando todas as regras correspondentes ou ao menos a regra determinante junto às demais acionadas.
- **Conflito entre bypass TLS e domínio monitorado**: Se um mesmo domínio corresponder tanto a `bypass_tls_domains` quanto a `monitored_domains`, a regra de `bypass_tls_domains` deve prevalecer para evitar quebrar aplicações com fixação de certificado (certificate pinning).
- **Corpos de requisição muito grandes ou binários**: Quando o corpo exceder o limite máximo configurável de inspeção (padrão 2 MB), o agente deve inspecionar os primeiros N bytes e, se não houver bloqueio, encaminhar o restante em streaming (*fail-open* parcial), preservando o upload completo sem causar esgotamento de memória.
- **Conteúdo comprimido ou fragmentado**: Requisições enviadas com transferência em blocos (chunked) ou com codificação compactada devem ter o fluxo preservado corretamente quando permitidas, sem corromper os dados entregues ao destino.
- **Certificado de destino inválido ou expirado**: Durante a inspeção TLS, o agente não deve mascarar falhas de validação de certificado do servidor de destino como se fossem conexões confiáveis.
- **Indisponibilidade prolongada do canal de alertas (C2/Telegram)**: Se o envio assíncrono de um alerta falhar por queda de rede ou indisponibilidade do C2, o agente deve persistir o evento em fila transacional local (*store-and-forward*) com teto máximo configurável de eventos em disco (descartando os mais antigos apenas se o limite de segurança for atingido), reenviando com recuo progressivo quando o C2 voltar, apagando o registro local ao receber confirmação de aceite (`202 Accepted`), e garantindo ingestão idempotente por identificador único do alerta no C2 caso ocorra reenvio por tempo esgotado de rede.
- **Tráfego não-HTTP na porta 443 ou protocolos alternativos**: Conexões que utilizam a porta 443 para protocolos não-TLS ou tunelamento especial não devem derrubar o agente; falhas de handshake devem ser tratadas com segurança e estabilidade.
- **Exposição de segredos nos alertas**: O trecho enviado ao SOC/Telegram deve sempre mascarar o dado sensível detectado exibindo apenas os 4 primeiros caracteres seguidos de `*` para o restante (ou `****` se tiver 4 caracteres ou menos), evitando que o próprio canal de alertas se torne um novo vetor de vazamento de credenciais.
- **Estação sem sessão física de console ativa (ex.: apenas RDP ou tela bloqueada sem logon)**: Quando não houver sessão interativa de console ativa no Windows, o agente deve atribuir o alerta ao fallback `SYSTEM` sem falhar ou bloquear o tráfego (atribuição por múltiplos usuários RDP simultâneos fica fora do escopo inicial).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: O sistema MUST operar em estações Windows inspecionando tráfego web HTTP e HTTPS de saída (portas 80 e 443) com decisão 100% local, sem jamais realizar consultas síncronas a serviços externos durante o processamento de uma requisição.
- **FR-002**: O sistema MUST carregar uma Autoridade Certificadora Raiz (certificado e chave privada) configurada para emitir dinamicamente certificados de servidor durante a inspeção TLS de domínios monitorados.
- **FR-003**: O sistema MUST suportar políticas de segurança estruturadas contendo versão (`version`), modo global (`mode`), lista de domínios monitorados (`monitored_domains`), lista de domínios em bypass TLS (`bypass_tls_domains`) e lista de regras de expressão regular (`regex_rules` com `id`, `pattern` e `action`).
- **FR-004**: O sistema MUST suportar correspondência exata e correspondência por subdomínio curinga (ex.: `*.dominio.com`) nas listas `monitored_domains` e `bypass_tls_domains`.
- **FR-005**: Quando `monitored_domains` estiver vazia, o sistema MUST inspecionar todos os domínios de saída que não estejam presentes em `bypass_tls_domains`.
- **FR-006**: O sistema MUST dar precedência a `bypass_tls_domains` sobre `monitored_domains`, tunelando conexões para domínios em bypass sem decriptação TLS nem substituição de certificado.
- **FR-007**: Para requisições em domínios monitorados, o sistema MUST inspecionar URL completa, cabeçalhos e corpo da requisição contra todas as regras de expressão regular pré-compiladas da política ativa.
- **FR-008**: Quando uma regra com ação `block` for acionada (com a política em modo de bloqueio ativo), o sistema MUST interromper a requisição antes de encaminhá-la ao destino final e retornar uma resposta HTTP `403 Forbidden` ao cliente.
- **FR-009**: Quando uma regra com ação `alert_only` for acionada, ou quando nenhuma regra for violada, o sistema MUST encaminhar a requisição ao servidor de destino preservando integralmente o corpo original da requisição (restauração completa do fluxo após leitura).
- **FR-010**: Quando múltiplas regras forem acionadas na mesma requisição, o sistema MUST aplicar a ação mais restritiva (`block` prevalece sobre `alert_only`).
- **FR-011**: O sistema MUST manter a política ativa em cache local em memória de forma segura para acesso concorrente, pré-compilando as expressões regulares no momento do carregamento ou atualização.
- **FR-012**: O sistema MUST sincronizar a política a partir do Plano de Controle em segundo plano em intervalo configurável (padrão de 60 segundos), persistindo localmente no armazenamento embarcado da estação a última política válida recebida (para sobreviver a reinicializações offline) e, em caso de indisponibilidade do Plano de Controle ou política recebida inválida, MUST manter em operação a última política válida em cache (ou política local inicial).
- **FR-013**: O sistema MUST despachar alertas de segurança de forma totalmente assíncrona para o Plano de Controle sempre que uma regra (`block` ou `alert_only`) for acionada, sem bloquear nem realizar I/O de disco síncrono na resposta ao usuário, utilizando uma fila local transacional *store-and-forward* no agente que persiste alertas pendentes durante períodos offline, reenvia-os quando o C2 retornar e apaga cada alerta do disco imediatamente após confirmação `202 Accepted`.
- **FR-014**: Cada alerta enviado MUST conter identificador único (`id`), identificação do usuário da estação (resolvendo o usuário da sessão interativa de console ativa do Windows, preservando o login de domínio/AD como `DOMÍNIO\usuário` quando disponível e usando `SYSTEM` como fallback quando não houver sessão de console ativa — sessões múltiplas/RDP ficam fora do escopo inicial), nome do host (hostname), data/hora do evento, URL de destino, versão da política, identificador(es) da regra acionada, ação aplicada e trecho mascarado do dado sensível detectado exibindo exclusivamente os 4 primeiros caracteres e mascarando todo o restante com `*` (ou `****` para correspondências de até 4 caracteres), nunca expondo a credencial completa em texto claro.
- **FR-015**: O Plano de Controle MUST centralizar a persistência durável de alertas/logs de auditoria (com ingestão idempotente por `id`) e do histórico de versões de políticas de segurança em banco de dados relacional centralizado, expondo uma API Web completa (pronta para consumo por agentes e por uma futura plataforma web, com filtros de consulta de alertas) e um Bot do Telegram para o SOC receber alertas mascarados e executar comandos administrativos básicos (consultar política, alternar modo e adicionar/remover domínios ou regras) restritos a `chat_id`(s) autorizados, exigindo na API tokens Bearer estáticos distintos (token de agente vs. token administrativo do SOC) e mantendo cache de leitura *write-through* em memória com validação por versão na frente do banco central para atender sincronizações frequentes sem sobrecarregar a persistência.
- **FR-016**: No modo de interceptação transparente, o sistema MUST capturar e redirecionar automaticamente o tráfego TCP de saída das portas 80 e 443 da estação Windows para o motor de inspeção local, sem exigir configuração manual de proxy nos navegadores ou aplicativos.
- **FR-017**: O mecanismo de interceptação transparente MUST identificar e ignorar todo tráfego de rede originado pelo próprio processo do agente para prevenir loops infinitos de redirecionamento.
- **FR-018**: O sistema MUST operar em modelo fail-open no modo transparente: se o agente travar, encerrar inesperadamente ou for parado, o tráfego de saída da estação deve voltar a fluir diretamente sem bloquear o acesso à rede.
- **FR-019**: O sistema MUST suportar execução como Serviço do Windows com inicialização automática sob conta de sistema privilegiada, configurado com reinício automático escalonado (5s, 10s e 30s) em caso de encerramento inesperado ou saída com erro não-zero (mantendo Fail-Open durante o intervalo de reinício), gravando logs operacionais estruturados em arquivo local protegido (`%ProgramData%\Oni\logs\oni-agent.log`) no modo serviço (mantendo `stdout` no modo interativo), além de fornecer procedimento automatizado de instalação/remoção do serviço e instalação da Root CA no repositório confiável da máquina; na desinstalação interativa, o procedimento MUST perguntar ao administrador se deseja remover a Root CA (suportando também opção explícita para execuções automatizadas).
- **FR-020**: O sistema MUST impor limites máximos configuráveis para o tamanho do corpo inspecionado por requisição (padrão de 2 MB, inspecionando os primeiros N bytes e encaminhando o restante em streaming quando permitido), para o buffer em memória de entrada da telemetria assíncrona, para a capacidade máxima da fila offline em disco (padrão de 10.000 alertas pendentes) e para o arquivo de log operacional local no modo serviço (rotação automática por tamanho com limite padrão de 10 MB por arquivo e retenção de até 3 arquivos rotacionados), evitando consumo descontrolado de RAM ou disco sob tráfego intenso ou indisponibilidade prolongada do C2.

### Key Entities *(include if feature involves data)*

- **Política de Segurança (Security Policy)**: Conjunto versionado de configurações de proteção que define `version`, `mode` global, `monitored_domains`, `bypass_tls_domains` e `regex_rules`. Existe sempre uma única política ativa em memória por estação, substituída atomicamente a cada atualização válida.
- **Regra de Detecção (Detection Rule)**: Regra individual vinculada a uma Política de Segurança, identificada por `id` único, contendo `pattern` (expressão regular validada) e `action` (`block` ou `alert_only`).
- **Requisição Inspecionada (Inspected Request)**: Representação lógica de uma requisição HTTP/HTTPS interceptada, composta por host de destino, método, URL completa, cabeçalhos, amostra/corpo inspecionável e metadados de origem, resultando em uma Decisão de Inspeção (`allow`, `alert_only` ou `block`).
- **Evento de Alerta (Security Alert)**: Registro de incidente gerado quando uma ou mais regras são acionadas, contendo `timestamp`, `username` (usuário da sessão interativa ativa / login corporativo AD com fallback para `SYSTEM`), `hostname`, `url`, `rule_id`(s), `action` aplicada e `masked_snippet` (4 primeiros caracteres visíveis + restante mascarado).
- **Autoridade Certificadora Raiz (Root CA)**: Par de certificado raiz e chave privada sob controle da organização, instalado na estação Windows para permitir assinatura dinâmica de certificados durante a inspeção TLS.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% das requisições HTTP e HTTPS para domínios monitorados contendo padrões configurados com ação `block` são bloqueadas com resposta `403 Forbidden` antes de atingir o destino final.
- **SC-002**: 100% das requisições para domínios listados em `bypass_tls_domains` concluem o handshake TLS diretamente com o certificado original do servidor de destino, sem erro de certificado ou quebra de pinagem.
- **SC-003**: 100% das requisições permitidas ou classificadas como `alert_only` (incluindo requisições com corpo de dados) chegam ao servidor de destino com payload idêntico byte a byte ao enviado pelo cliente.
- **SC-004**: O tempo adicional introduzido pela inspeção local em requisições comuns sem correspondência de bloqueio permanece abaixo de 50 ms no percentil 95, sem aumento perceptível mesmo quando o Plano de Controle está completamente indisponível.
- **SC-005**: Atualizações válidas de política publicadas pelo SOC entram em vigor nas estações conectadas dentro de 1 ciclo de sincronização configurado (padrão <= 60 segundos), sem queda de conexões em andamento.
- **SC-006**: Alertas de violações (`block` e `alert_only`) são entregues ao repositório central do SOC e ao canal de notificação em menos de 5 segundos em condições normais de rede, com 100% dos valores sensíveis mascarados; durante indisponibilidade temporária do Plano de Controle (até o limite da fila local), 100% dos alertas gerados offline são entregues sem duplicação após a reconexão e removidos do armazenamento local da estação imediatamente após a confirmação de recebimento.
- **SC-007**: Em modo de interceptação transparente, 100% das requisições de saída nas portas 80 e 443 originadas por navegadores ou clientes sem proxy configurado são inspecionadas sem ocorrência de loops de rede, e a conectividade direta da máquina é restaurada em menos de 3 segundos após o encerramento abrupto do agente (fail-open).
- **SC-008**: Após reinicialização da estação Windows com o serviço instalado, o agente retoma operação de inspeção automaticamente em menos de 30 segundos após a inicialização do sistema, e tentativas de parada por usuários não administradores são recusadas em 100% dos casos.

## Assumptions

- **Ambiente Alvo**: O agente destina-se a estações de trabalho Windows (64 bits) em ambiente corporativo onde a organização possui autoridade administrativa para instalar uma Root CA corporativa e registrar serviços de sistema.
- **Precedência de Modo Global**: Assume-se que quando o campo `mode` da política está definido como `"block"`, cada regra executa sua própria `action` (`block` ou `alert_only`); caso `mode` seja configurado para modo somente auditoria/alerta (ex.: `"alert_only"`), todas as regras operam sem bloquear o usuário.
- **Escopo de Protocolos na Versão Inicial**: O foco inicial é tráfego HTTP e HTTPS sobre TCP nas portas 80 e 443; tráfego HTTP/3 sobre QUIC (UDP 443) não é inspecionado diretamente na versão inicial (navegadores podem fazer fallback para TCP ou ser tratados em evolução futura).
- **Limite Padrão de Inspeção de Corpo**: O limite padrão de inspeção de corpo por requisição é de 2 MB (configurável), aplicando *fail-open* parcial em streaming para corpos maiores sem interromper uploads legítimos nem exaurir memória.
- **Política Inicial / Fallback**: Na primeira inicialização sem conectividade com o Plano de Controle, o agente pode operar com uma política local de bootstrap ou em modo permissivo até a primeira sincronização bem-sucedida.
- **Restrições Técnicas e Didáticas**: Requisitos de pilha tecnológica, estilo arquitetural em camadas, mecanismo de interceptação de rede e o guia didático obrigatório (`AGENTS.md`) para acompanhamento do desenvolvimento serão consolidados na Constituição do projeto e no Plano de Implementação (`/speckit-plan`), mantendo esta especificação focada no comportamento funcional e nos critérios de aceitação.
