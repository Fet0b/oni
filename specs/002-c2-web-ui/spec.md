# Feature Specification: Interface Web do Plano de Controle (C2)

**Feature Branch**: `002-c2-web-ui`

**Created**: 2026-12-07

**Status**: Draft

**Input**: User description: "adicione uma interface web para o modulo do c2, consumindo a api já desenvolvida."

## Clarifications

### Session 2026-12-07

- Q: Como a interface web deve ser disponibilizada em relação à porta de rede da API do C2 utilizada pelos agentes nas estações? → A: Opção B — Ativa na mesma porta da API do C2 por padrão, com opção de configuração para desabilitá-la ou servi-la em um endereço/porta dedicado ao SOC.
- Q: Como a sessão autenticada do analista no navegador deve se comportar ao recarregar a página e durante períodos de inatividade? → A: Opção B — Mantida enquanto a aba do navegador estiver aberta (sobrevive a recarregamentos), sem expiração automática por inatividade para facilitar monitoramento contínuo no SOC, encerrando ao fechar a aba, ao acionar Sair ou quando invalidada pelo servidor.
- Q: Antes de publicar alterações na política de segurança, que nível de verificação preventiva a interface web deve oferecer ao analista? → A: Opção B — Resumo das alterações com confirmação explícita antes de publicar, além de simulador local para testar textos de exemplo contra as regras regex e domínios contra a precedência bypass/monitored antes da publicação.
- Q: Além dos filtros nativos da API do C2 (`hostname`, `username`, `action` e `limit`), a tela de alertas deve oferecer recursos locais sobre os eventos já carregados? → A: Opção A — Busca textual local nos resultados carregados (URL parcial, `rule_ids`, `policy_version` e `masked_snippet`) e exportação dos alertas filtrados em CSV e JSON (100% no cliente, sem novos endpoints na API).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Acesso Autenticado do SOC e Visão Geral Operacional (Priority: P1)

Um analista do SOC (Security Operations Center) acessa o endereço do Plano de Controle (C2) diretamente pelo navegador para acompanhar o estado operacional do ambiente DLP. Antes mesmo de entrar ou logo no acesso inicial, a interface confirma se o serviço do C2 está operacional e exibe a versão da política ativa. Para acessar dados sensíveis de telemetria e gestão de políticas, o analista autentica-se informando a credencial administrativa do SOC já utilizada pela API do C2. Uma vez autenticado, visualiza um painel inicial resumido com o estado do C2, a versão e o modo global da política ativa (`block` ou `alert_only`), quantitativos de domínios monitorados, domínios em bypass TLS e regras de detecção cadastradas, além de um resumo dos alertas mais recentes (total, bloqueios e somente alerta), podendo encerrar a sessão a qualquer momento.

**Why this priority**: Estabelece a porta de entrada segura da interface web, garante a segregação de privilégios já exigida pelo Plano de Controle e entrega valor imediato de observabilidade operacional ao SOC consumindo apenas a API já existente.

**Independent Test**: Pode ser testada integralmente abrindo a interface web com o C2 em execução, tentando autenticar sem credencial, com credencial inválida e com credencial de agente (todos devem ser recusados), autenticando com a credencial administrativa válida para visualizar o painel operacional completo e encerrando a sessão para confirmar o bloqueio imediato de acesso posterior.

**Acceptance Scenarios**:

1. **Given** o servidor do C2 em operação e um analista sem sessão ativa, **When** acessa a interface web pelo navegador, **Then** é apresentada a tela de autenticação administrativa com indicação clara do estado de saúde do serviço C2.
2. **Given** a tela de autenticação aberta, **When** o usuário informa uma credencial inválida ou uma credencial exclusiva de agente de estação, **Then** a interface recusa o acesso exibindo uma mensagem clara diferenciando credencial inválida de credencial sem permissão administrativa, sem expor dados de políticas ou alertas.
3. **Given** a tela de autenticação aberta, **When** o analista informa a credencial administrativa válida do SOC, **Then** a interface valida a credencial contra a API do C2, inicia a sessão ativa do navegador e exibe o painel operacional com versão da política ativa, modo global, contadores de domínios/regras e resumo dos alertas recentes.
4. **Given** um analista autenticado na interface web, **When** aciona a opção de sair (encerrar sessão), **Then** a credencial é removida da sessão do navegador, os dados carregados em tela são limpos e o usuário retorna à tela de autenticação.

---

### User Story 2 - Consulta, Filtragem e Investigação de Alertas de Segurança (Priority: P2)

Um analista do SOC precisa investigar incidentes DLP gerados pelas estações monitoradas sem depender exclusivamente de consultas manuais ou notificações pontuais no Telegram. Na seção de alertas da interface web, o analista visualiza a lista centralizada de eventos ordenados do mais recente para o mais antigo, contendo data/hora, usuário da estação, nome da estação (`hostname`), URL de destino, versão da política, regras acionadas (`rule_ids`), ação aplicada (`block` ou `alert_only`) e trecho mascarado do dado sensível (`masked_snippet`). O analista pode combinar filtros de estação, usuário, ação e limite de registros (entre 1 e 500, com padrão de 50), inspecionar todos os detalhes de um alerta individual (especialmente URLs extensas ou múltiplas regras acionadas) e atualizar a listagem manualmente ou ativar atualização periódica automática durante o monitoramento ativo.

**Why this priority**: A triagem e investigação de incidentes é a atividade mais frequente do dia a dia do SOC; oferecer visualização estruturada e filtros sobre os alertas já centralizados no C2 acelera drasticamente a resposta a incidentes.

**Independent Test**: Pode ser testada com alertas previamente ingeridos no C2 (combinando ações `block` e `alert_only`, múltiplos usuários e estações), aplicando cada filtro individualmente e em conjunto, verificando a ordenação cronológica decrescente, abrindo a visualização detalhada de um evento e confirmando que os dados sensíveis permanecem integralmente mascarados.

**Acceptance Scenarios**:

1. **Given** um analista autenticado e alertas registrados no C2, **When** acessa a visualização de alertas, **Then** os eventos mais recentes são exibidos em ordem decrescente de data/hora com destaque visual claro entre eventos `block` e `alert_only`, preservando o mascaramento original do trecho sensível.
2. **Given** a lista de alertas carregada, **When** o analista aplica filtros por `hostname`, `username`, `action` (`block` ou `alert_only`) e/ou ajusta o limite de resultados (de 1 a 500), **Then** a interface consulta a API existente do C2 com esses critérios e atualiza a listagem exibindo apenas os eventos correspondentes, além de permitir limpar rapidamente os filtros aplicados.
3. **Given** um alerta exibido na listagem contendo URL extensa ou múltiplas regras acionadas, **When** o analista seleciona o alerta para inspeção detalhada, **Then** todos os campos do evento (`id`, `timestamp`, `username`, `hostname`, `url`, `policy_version`, `rule_ids`, `action` e `masked_snippet`) são exibidos de forma legível, completa e segura (sempre como texto, nunca interpretados como conteúdo executável).
4. **Given** o analista acompanhando incidentes na tela de alertas, **When** aciona a atualização manual ou habilita a atualização automática periódica, **Then** novos eventos ingeridos pelo C2 aparecem na listagem respeitando os filtros ativos, sem interromper ou perder os critérios preenchidos pelo analista.
5. **Given** alertas carregados na listagem, **When** o analista informa um termo na busca textual local (como parte de uma URL, identificador de regra ou versão da política) e aciona a exportação, **Then** a listagem é refinada instantaneamente preservando os filtros consultados na API e os alertas atualmente visíveis podem ser exportados em CSV ou JSON com o mascaramento integralmente preservado.

---

### User Story 3 - Gestão Visual e Publicação da Política de Segurança Ativa (Priority: P3)

Um analista do SOC precisa ajustar rapidamente a política DLP distribuída às estações — alternando o modo global entre bloqueio e somente alerta, adicionando ou removendo domínios monitorados ou em bypass TLS, e criando, editando ou removendo regras de detecção — sem risco de erros manuais de formatação. Na seção de políticas da interface web, o analista visualiza a política ativa organizada por seções claras (identificação/versão e modo global, domínios em bypass TLS, domínios monitorados e regras de detecção), realiza edições em rascunho com feedback imediato sobre precedências e inconsistências, define ou aceita a sugestão de um novo identificador de versão e publica a nova política atomicamente através da API existente do C2. Caso a API rejeite alguma regra (por exemplo, expressão regular malformada ou identificador duplicado), a interface exibe a causa exata do erro e mantém o rascunho intacto para correção.

**Why this priority**: Substitui alterações manuais propensas a erro por um fluxo guiado e auditável de administração de políticas, reduzindo o tempo de resposta do SOC contra novos vetores de vazamento sem comprometer a validação atômica já existente no C2.

**Independent Test**: Pode ser testada editando o modo global, adicionando/removendo domínios em ambas as listas e criando/alterando/removendo regras de detecção, publicando a política válida e confirmando que a nova versão passa a ser retornada pela API do C2, bem como tentando publicar uma regra inválida para confirmar exibição clara do erro sem perda do rascunho.

**Acceptance Scenarios**:

1. **Given** um analista autenticado acessando a seção de política, **When** a tela carrega, **Then** são exibidos a versão atual, o modo global (`block` ou `alert_only`), a lista de `bypass_tls_domains`, a lista de `monitored_domains` (com aviso explicativo quando vazia indicando que todos os domínios fora do bypass são inspecionados) e a tabela de `regex_rules` (`id`, `pattern`, `action`).
2. **Given** a política carregada em edição, **When** o analista altera o modo global, adiciona ou remove entradas em `monitored_domains` ou `bypass_tls_domains` (exatas ou curingas como `*.dominio.com`), ou inclui, edita ou remove regras de detecção, **Then** a interface indica visualmente que há alterações não publicadas e permite descartá-las para recarregar a política ativa do C2 antes da publicação.
3. **Given** alterações válidas preparadas pelo analista, **When** aciona a publicação da política com um identificador de versão válido (manual ou sugerido automaticamente pela interface), **Then** a política completa é enviada à API do C2, a nova versão ativa é confirmada visualmente e a interface atualiza seu estado com a política publicada.
4. **Given** um rascunho contendo erro de validação (como expressão regular sintaticamente inválida, identificador de regra duplicado ou versão vazia), **When** o analista tenta publicar, **Then** a publicação é impedida ou rejeitada com a mensagem de erro retornada pela validação, sem descartar o rascunho em edição para que o analista corrija e tente novamente.
5. **Given** a edição das listas de domínios, **When** o mesmo domínio ou padrão aparece simultaneamente em `monitored_domains` e `bypass_tls_domains`, **Then** a interface exibe um alerta visual informativo lembrando que `bypass_tls_domains` sempre possui precedência máxima sobre `monitored_domains`.
6. **Given** um rascunho de política em edição, **When** o analista testa um domínio ou texto de amostra no simulador local e em seguida aciona a publicação, **Then** o simulador apresenta imediatamente a decisão de domínio (`bypass`, `inspecionado` ou `ignorado`) e as regras/ação efetiva resultantes do rascunho, e antes do envio final à API do C2 é exibido um resumo das alterações (adições, modificações e remoções) exigindo confirmação explícita.

---

### User Story 4 - Visualização, Importação e Exportação da Definição Completa da Política (Priority: P4)

Um engenheiro de segurança ou analista avançado precisa fazer backup da política ativa, revisar todas as alterações em bloco ou importar uma política previamente versionada entre ambientes (por exemplo, de homologação para produção). A interface web oferece, de forma integrada à gestão de políticas, um modo de visualização/edição direta da definição textual completa da política e ações rápidas para copiar ou baixar a política ativa e carregar uma definição completa para revisão antes da publicação, mantendo total sincronia com o editor visual e passando obrigatoriamente pela mesma validação da API do C2 ao publicar.

**Why this priority**: Complementa o editor visual atendendo fluxos operacionais avançados de auditoria, versionamento externo e migração em lote sem exigir novas funcionalidades no servidor do C2.

**Independent Test**: Pode ser testada exportando a política ativa, modificando o arquivo exportado com novas regras, importando-o de volta na interface web, revisando as alterações refletidas no editor visual e publicando a nova versão pela API do C2.

**Acceptance Scenarios**:

1. **Given** um analista autenticado na seção de política, **When** aciona a exportação ou visualização da definição completa da política ativa, **Then** pode copiar ou baixar o documento completo contendo exatamente a política ativa atual.
2. **Given** um arquivo ou conteúdo textual válido de política preparado externamente, **When** o analista importa ou edita esse conteúdo no modo avançado, **Then** a interface valida a estrutura sintática localmente, sincroniza os campos no editor visual para revisão e permite publicar a política pela API do C2.
3. **Given** um conteúdo textual malformado fornecido no modo avançado ou importação, **When** o analista tenta aplicá-lo, **Then** a interface informa o erro de formatação imediatamente sem corromper nem sobrescrever a política ativa ou o rascunho anterior válido.

---

### Edge Cases

- **Indisponibilidade temporária do C2 durante o uso**: Se o serviço do C2 ficar inacessível ou lento enquanto o analista navega, a interface deve exibir claramente o estado de falha de comunicação e oferecer tentativa manual de recarregamento, sem travar a página nem apagar rascunhos de política não salvos.
- **Credencial administrativa invalidada ou alterada no servidor durante a sessão**: Se a API passar a recusar a credencial em uso por falha de autenticação ou falta de permissão, a interface deve notificar o motivo, encerrar a sessão local e solicitar nova autenticação administrativa.
- **Alteração concorrente da política por outro analista ou via Bot do Telegram**: Se a política ativa no C2 mudar (versão diferente da carregada inicialmente) enquanto o analista edita um rascunho na interface web, a interface deve detectar ou alertar sobre a divergência de versão ao tentar publicar, oferecendo opção de recarregar a versão mais recente ou confirmar explicitamente a substituição, evitando sobrescrita silenciosa de alterações do SOC.
- **Conteúdo potencialmente malicioso em campos de alerta**: Como URLs acessadas pelos usuários, nomes de estação ou trechos mascarados provêm de tráfego externo/estações, qualquer caractere especial ou trecho semelhante a marcação/script deve ser renderizado estritamente como texto literal, impedindo execução indevida no navegador do analista.
- **Lista de alertas vazia ou filtros sem correspondência**: Quando não houver alertas registrados no C2 ou nenhum evento atender aos filtros aplicados, a interface deve apresentar um estado vazio claro diferenciando ausência total de incidentes de filtro restritivo (com atalho para limpar filtros).
- **Limite de consulta fora da faixa aceita pela API**: A interface deve restringir ou validar o parâmetro de limite de alertas entre 1 e 500, prevenindo requisições inválidas e orientando o analista caso informe um valor fora dessa faixa.
- **Tentativa de publicação de política mantendo exatamente a mesma versão**: Como os agentes utilizam a versão da política para detectar atualizações, a interface deve alertar ou sugerir automaticamente uma nova versão distinta sempre que houver alterações em relação à política ativa carregada.
- **Lista `monitored_domains` vazia**: Deve ser tratada como válida (nunca como erro), exibindo explicitamente ao analista o significado operacional dessa configuração (inspeção de todos os domínios exceto `bypass_tls_domains`).
- **Mudança para modo global `alert_only`**: Quando o analista alterar o modo global de `block` para `alert_only`, a interface deve destacar claramente que o bloqueio ativo será suspenso em todas as estações (modo somente auditoria) ao publicar.
- **Uso em diferentes larguras de tela**: A interface deve permanecer legível e operável tanto em monitores de SOC (desktop amplo) quanto em telas menores (notebooks/tablets), evitando quebra de tabelas ou ocultação de botões críticos de ação.
- **Interface web desabilitada ou isolada em porta dedicada**: Quando o operador configurar o C2 com a interface web desabilitada ou vinculada a um endereço/porta exclusivo do SOC, a porta principal da API deve continuar atendendo normalmente agentes e clientes administrativos sem expor a interface web.
- **Exportação tabular de alertas com conteúdo potencialmente interpretável por planilhas**: Ao exportar alertas em formato CSV, campos provenientes de fontes externas (como URLs, usuários ou trechos) que iniciem com caracteres interpretáveis como fórmulas por editores de planilha devem ser neutralizados com segurança, preservando o mascaramento dos segredos.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: O sistema MUST disponibilizar a interface web como parte integrada do módulo do Plano de Controle (C2), ativa por padrão no mesmo endereço/porta da API já existente e com opção de configuração para desabilitá-la completamente ou servi-la em um endereço/porta dedicado ao SOC (isolado da porta exposta aos agentes), sem exigir implantação de servidor adicional e sem interferir nas rotas nem no comportamento dos clientes automatizados já existentes (agentes e Bot do Telegram).
- **FR-002**: A interface web MUST operar exclusivamente consumindo os recursos e contratos já expostos pela API existente do C2 (estado de saúde, leitura/atualização da política ativa e consulta filtrada de alertas), sem duplicar regras de persistência ou exigir novos endpoints de negócio no servidor.
- **FR-003**: A interface web MUST exibir o indicador de saúde operacional do C2 e a versão da política ativa obtidos a partir da verificação de saúde da API existente, informando claramente quando o serviço estiver indisponível.
- **FR-004**: A interface web MUST exigir autenticação mediante a credencial administrativa do SOC antes de exibir ou permitir qualquer consulta de alertas ou visualização/alteração da política de segurança.
- **FR-005**: A interface web MUST validar a credencial informada contra uma operação administrativa real da API do C2, rejeitando tanto credenciais inválidas quanto credenciais restritas a agentes de estação com mensagens distintas e compreensíveis.
- **FR-006**: A credencial administrativa informada MUST ser mantida exclusivamente durante o ciclo de vida da aba ativa do navegador (sobrevivendo a recarregamentos da página na mesma aba e sem expiração automática por inatividade, para suportar monitoramento contínuo em painel de SOC), nunca embutida em arquivos públicos da aplicação nem persistida após o fechamento da aba ou do navegador, e MUST ser imediatamente descartada quando o analista encerrar a sessão ou quando a API sinalizar revogação/invalidez da credencial.
- **FR-007**: Após autenticação, a interface web MUST apresentar uma visão geral operacional exibindo: estado do C2, versão da política ativa, modo global (`block` ou `alert_only`), total de domínios monitorados, total de domínios em bypass TLS, total de regras de detecção (quebradas por `block` e `alert_only`) e resumo quantitativo dos alertas recentes carregados.
- **FR-008**: A interface web MUST listar os alertas de segurança retornados pela API do C2 em ordem cronológica decrescente (mais recentes primeiro), exibindo para cada evento: data/hora, usuário (`username`), estação (`hostname`), URL de destino (`url`), versão da política (`policy_version`), regras acionadas (`rule_ids`), ação aplicada (`action`) e trecho mascarado (`masked_snippet`).
- **FR-009**: A interface web MUST permitir filtrar alertas utilizando os critérios suportados pela API existente do C2 — `hostname`, `username`, `action` (`block` ou `alert_only`) e `limit` (entre 1 e 500, padrão 50) — além de oferecer ação rápida para limpar filtros e recarregar os resultados.
- **FR-010**: A interface web MUST oferecer visualização detalhada de qualquer alerta individual selecionado, garantindo que todos os campos (inclusive URLs extensas e múltiplas regras) sejam legíveis e que nenhum dado de evento seja interpretado como código executável pelo navegador.
- **FR-011**: A interface web MUST suportar atualização manual da lista de alertas e uma opção controlável pelo analista de atualização periódica automática, preservando os filtros ativos a cada atualização.
- **FR-012**: A interface web MUST permitir visualizar e editar graficamente todos os campos da política de segurança ativa: `version`, `mode` (`block` ou `alert_only`), `monitored_domains`, `bypass_tls_domains` e `regex_rules` (criação, edição e remoção de regras com `id`, `pattern` e `action`).
- **FR-013**: A interface web MUST orientar claramente o analista sobre as regras de negócio do domínio durante a edição da política: precedência máxima de `bypass_tls_domains` sobre `monitored_domains` (sinalizando sobreposições), significado de `monitored_domains` vazia (inspeção abrangente fora do bypass) e impacto do modo global `alert_only` (suspensão de bloqueios ativos).
- **FR-014**: Antes e durante a publicação de uma nova política, a interface web MUST sinalizar alterações pendentes, sugerir automaticamente uma nova versão distinta da versão ativa atual quando houver modificações, exibir um resumo estruturado das alterações (adições, modificações e remoções em relação à política ativa) exigindo confirmação explícita antes do envio, verificar se a versão ativa no C2 mudou desde o carregamento inicial (prevenindo sobrescrita silenciosa de mudanças feitas por outro analista ou pelo Bot do Telegram) e permitir descartar alterações não publicadas.
- **FR-015**: Ao submeter a publicação da política à API existente do C2, a interface web MUST apresentar confirmação clara em caso de sucesso (atualizando a visualização com a versão publicada) e MUST exibir integralmente a mensagem de erro retornada pelo C2 em caso de rejeição (ex.: expressão regular inválida, identificador de regra duplicado ou campo obrigatório ausente), preservando o rascunho do analista para correção.
- **FR-016**: A interface web MUST oferecer visualização, cópia/exportação e importação/edição direta da definição textual estruturada completa da política ativa, sincronizada com o editor visual e sujeita à mesma validação prévia e publicação atômica pela API do C2.
- **FR-017**: A interface web MUST preservar rigorosamente a privacidade dos dados exibidos, nunca tentando desmascarar segredos nem expondo a credencial administrativa em texto claro após o envio ou em endereços de navegação.
- **FR-018**: A interface web MUST oferecer feedback visual claro para estados de carregamento, sucesso, validação, erro de comunicação e estados vazios, permanecendo acessível e usável em navegadores modernos tanto em desktop quanto em telas menores.
- **FR-019**: A interface web MUST disponibilizar um simulador local (sem exigir novos endpoints no C2) integrado ao editor de políticas que permita testar um domínio de exemplo contra a precedência `bypass_tls_domains` / `monitored_domains` e testar um texto de amostra contra as `regex_rules` do rascunho, exibindo o veredito esperado (decisão do domínio, regras correspondentes e ação efetiva considerando o `mode` global e a precedência de `block` sobre `alert_only`) e informando claramente quando a validação definitiva depender do motor do C2.
- **FR-020**: Sobre os alertas já carregados a partir da API do C2, a interface web MUST oferecer busca textual local (por correspondência parcial em `url`, `rule_ids`, `policy_version`, `hostname`, `username` e `masked_snippet`) e exportação dos alertas filtrados em arquivos CSV (com neutralização contra injeção de fórmulas em planilhas) e JSON, mantendo 100% do mascaramento dos dados sensíveis e sem exigir novos endpoints no servidor.

### Key Entities *(include if feature involves data)*

- **Sessão Administrativa do SOC**: Estado autenticado temporário do analista vinculado à aba ativa do navegador (sobrevivendo a recarregamentos e sem expiração automática por inatividade), encerrável ao fechar a aba, explicitamente pelo analista ou por invalidação do servidor.
- **Status Operacional do C2**: Retrato momentâneo da disponibilidade do Plano de Controle e da versão da política atualmente ativa em memória no servidor.
- **Política de Segurança Ativa (e Rascunho de Edição)**: Conjunto versionado de proteção contendo `version`, `mode` (`block` ou `alert_only`), `monitored_domains`, `bypass_tls_domains` e `regex_rules`, comparado em tela contra um rascunho local antes da publicação atômica.
- **Regra de Detecção**: Item individual da política composto por identificador único (`id`), padrão de expressão regular (`pattern`) e ação (`block` ou `alert_only`).
- **Evento de Alerta de Segurança**: Registro centralizado de violação DLP contendo `id`, `timestamp`, `username`, `hostname`, `url`, `policy_version`, `rule_ids`, `action` e `masked_snippet`.
- **Filtro de Consulta de Alertas**: Combinação de critérios (`hostname`, `username`, `action` e `limit`) aplicada pelo analista para restringir os eventos retornados pela API do C2.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Um analista do SOC consegue acessar a interface web, autenticar-se com a credencial administrativa e visualizar o estado operacional do C2 e os alertas recentes em menos de 30 segundos, sem uso de ferramentas externas ou linha de comando.
- **SC-002**: 100% das tentativas de acesso sem credencial, com credencial inválida ou com credencial de agente de estação são recusadas sem expor dados de políticas ou alertas.
- **SC-003**: Um analista consegue filtrar alertas por estação, usuário, ação ou limite e abrir os detalhes completos de um incidente específico em menos de 15 segundos, com 100% dos trechos sensíveis exibidos no formato mascarado e sem renderização executável de conteúdo externo.
- **SC-004**: Um analista consegue adicionar ou modificar uma regra de detecção ou domínio, revisar o impacto das alterações e publicar uma nova versão válida da política em menos de 2 minutos, com a nova versão refletida imediatamente para os agentes e demais consumidores da API do C2.
- **SC-005**: Em 100% das tentativas de publicação de política inválida (como expressão regular malformada ou ID duplicado), a interface exibe claramente a causa da rejeição e preserva 100% dos dados digitados no rascunho para correção imediata.
- **SC-006**: Em 100% dos casos em que a política ativa foi modificada externamente (ex.: via Bot do Telegram ou outro analista) durante uma edição em aberto, a interface alerta sobre a divergência de versão antes de sobrescrever a política ativa.
- **SC-007**: A adição da interface web ao módulo do C2 mantém 100% de compatibilidade com todos os clientes existentes da API (agentes Windows e Bot do Telegram), sem quebra de contratos nem exigência de serviços adicionais para publicação.

## Assumptions

- **Reutilização Estrita da API Existente**: Assume-se que a interface web consumirá exclusivamente as operações já implementadas no C2 (saúde do serviço, leitura e substituição integral da política ativa e consulta filtrada de alertas). Recursos não presentes na API atual — como histórico de versões de política com rollback, inventário de agentes conectados, gestão multiusuário com login/senha ou resolução/exclusão de alertas — estão fora do escopo desta entrega e podem ser incorporados em evoluções futuras.
- **Modelo de Autenticação Único do SOC**: Assume-se que o controle de acesso da interface web reutiliza a credencial administrativa única do SOC já configurada no C2, mantendo a segregação estrita em relação à credencial de agentes definida na Constituição do projeto.
- **Idioma da Interface**: Assume-se que a interface web será apresentada em português do Brasil (pt-BR), alinhada à documentação e aos textos operacionais do projeto, preservando os nomes técnicos exatos dos campos de política/alerta (`block`, `alert_only`, `monitored_domains`, `bypass_tls_domains`, etc.) quando útil para o analista do SOC.
- **Ambiente de Acesso**: Assume-se acesso por navegadores web modernos (desktop prioritariamente para operação de SOC, com adaptação responsiva para notebooks e tablets) dentro da rede corporativa, VPN ou atrás de proxy reverso com TLS, conforme as topologias já documentadas para o C2.
- **Compatibilidade com Empacotamento do C2**: Assume-se que a interface web será distribuída junto ao módulo do C2 de forma autocontida, sem introduzir serviços extras no deploy padrão nem dependências externas obrigatórias em tempo de execução para o navegador do analista (permitindo uso inclusive em redes corporativas isoladas / sem acesso público à internet).
