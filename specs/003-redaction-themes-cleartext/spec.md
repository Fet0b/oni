# Feature Specification: Configurações de Tema, Substituição de Credenciais em Trânsito e Exibição em Texto Claro no Painel

**Feature Branch**: `003-redaction-themes-cleartext`  
**Created**: 2026-12-07  
**Status**: Approved  
**Input**: User description: "Crie um botão de configurações no painel, nele deve ser possível alternar entre temas. Eu gosto desse atual mas acho que para muitos, um tema mais classico de ferramentas corporativa pode servir melhor. Além disso, precisamos de uma forma de substituir o input do usuário, colocando um texto, definido ao criar a regra, para a credencial do usuário, assim ao enviar para sites monitorados, a credencial é substituída e na IA só é processado aquilo que pode ser. Também precisamos que as credenciais cheguem ao painel em texto claro, PRECISO conseguir resetar o token e saber qual das minhas senhas foi comprometida, não posso ficar somente com o texto com asteriscos."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Substituição de Credenciais em Trânsito para Sites e IAs Monitoradas (Priority: P1)

Como administrador de segurança, quero configurar regras de detecção capazes de substituir automaticamente credenciais ou segredos encontrados no envio do usuário por um texto substituto definido na própria regra, permitindo que colaboradores continuem utilizando sites e ferramentas de inteligência artificial monitoradas sem expor dados confidenciais ao provedor externo.

**Why this priority**: Permite continuidade operacional segura ao usar serviços externos e ferramentas de IA generativa, impedindo que segredos cheguem ao destino sem interromper o fluxo de trabalho do usuário com um bloqueio total.

**Independent Test**: Pode ser testada isoladamente criando uma regra de substituição com um texto substituto personalizado, enviando uma mensagem contendo uma credencial para um domínio monitorado e verificando que o destino recebe exclusivamente o texto substituto no lugar da credencial enquanto um evento é registrado no Control Plane.

**Acceptance Scenarios**:

1. **Given** que o administrador está criando ou editando uma regra no painel, **When** seleciona a ação de substituição e define um texto substituto personalizado (por exemplo, `[CREDENCIAL_REMOVIDA]`), **Then** o sistema valida que o texto substituto não está vazio e salva a regra na política.
2. **Given** uma política ativa com regra de substituição para chaves ou tokens em um site ou ferramenta de IA monitorada, **When** um usuário envia um prompt contendo texto comum misturado com uma ou mais credenciais para esse destino, **Then** todas as ocorrências das credenciais são substituídas pelo texto definido na regra antes de saírem da estação, enquanto o restante da mensagem chega íntegro ao destino.
3. **Given** que a política possui simultaneamente uma regra de bloqueio e uma regra de substituição acionadas pela mesma requisição, **When** o conteúdo é avaliado, **Then** a ação mais restritiva (bloqueio) prevalece e impede o envio externo.
4. **Given** que o administrador deseja validar o comportamento antes de publicar uma política, **When** utiliza o simulador local no editor de políticas informando um domínio monitorado e um texto com segredo, **Then** o simulador exibe o veredito de substituição, as regras acionadas e a prévia exata do texto após a substituição.

---

### User Story 2 - Identificação de Credenciais em Texto Claro no Painel para Revogação (Priority: P1)

Como administrador responsável por resposta a incidentes, preciso que as credenciais interceptadas cheguem ao painel do Control Plane em texto claro para identificar exatamente qual token, chave de acesso ou senha foi exposta e conseguir revogá-la ou redefini-la imediatamente, sem depender apenas de trechos parcialmente ocultos por asteriscos.

**Why this priority**: Sem saber exatamente qual segredo foi vazado (especialmente quando há múltiplas chaves ou senhas parecidas), a equipe de segurança não consegue revogar o token certo nem conter o incidente com rapidez.

**Independent Test**: Pode ser testada isoladamente disparando uma detecção de regra (bloqueio, substituição ou somente alerta) na estação e verificando no painel do Control Plane que o incidente registrado permite identificar e copiar o valor exato da credencial comprometida, mantendo também a exibição normal de alertas antigos sem texto claro.

**Acceptance Scenarios**:

1. **Given** que uma regra de bloqueio, substituição ou somente alerta é acionada na estação, **When** o incidente é recebido pelo Control Plane, **Then** o valor original da credencial detectada chega vinculado ao evento de alerta junto com usuário, estação, regra acionada, destino e data/hora, mantendo a integração existente com Telegram intacta (mascarada).
2. **Given** um administrador autenticado investigando um incidente no painel do Control Plane, **When** abre a lista ou os detalhes do alerta, **Then** vê o trecho mascarado por padrão e, ao acionar **Revelar / Copiar**, visualiza e copia o segredo exato em texto claro para revogação/reset imediato, gerando automaticamente um registro correspondente nos Logs de Auditoria.
3. **Given** a existência de alertas históricos registrados antes desta melhoria que possuem apenas o trecho mascarado, **When** o administrador consulta a lista ou abre os detalhes desses alertas antigos, **Then** o painel os exibe normalmente com indicação clara de que o valor original não está disponível para eventos legados.

---

### User Story 3 - Botão de Configurações e Alternância de Temas no Painel (Priority: P2)

Como operador do Control Plane, quero um botão de Configurações no painel para alternar entre o tema escuro atual (**Oni Purple Ops**) e um tema claro sóbrio (**Corporativo Clássico**), adaptando a interface tanto para quem prefere a estética de terminal cyber-ops quanto para quem prefere o padrão tradicional de ferramentas empresariais.

**Why this priority**: Reduz atrito de adoção em ambientes corporativos sem remover a identidade visual atual apreciada por equipes técnicas.

**Independent Test**: Pode ser testada isoladamente acessando o painel, abrindo o botão de Configurações, alternando entre os dois temas disponíveis e confirmando que toda a interface muda imediatamente e mantém a preferência após recarregar o navegador.

**Acceptance Scenarios**:

1. **Given** um operador autenticado no painel do Control Plane, **When** clica no botão **Configurações** e seleciona o tema **Corporativo Clássico**, **Then** todas as áreas do painel (barra superior, cartões, tabelas, formulários, botões, badges e modais) passam imediatamente a usar a paleta clara corporativa com alto contraste e legibilidade, sem recarregar a página.
2. **Given** que o operador escolheu um tema nas Configurações, **When** recarrega a página ou fecha e reabre o painel posteriormente no mesmo navegador, **Then** o tema escolhido permanece aplicado automaticamente sem alterar a preferência de outros operadores em outros navegadores.
3. **Given** que o operador possui alterações não publicadas em um rascunho de política, **When** abre as Configurações e troca de tema, **Then** o rascunho em edição e os filtros da tela atual são preservados integralmente.

---

### Edge Cases

- **Múltiplas credenciais na mesma requisição**: Se um texto enviado a uma IA contiver duas ou mais credenciais (da mesma regra ou de regras de substituição diferentes), todas devem ser substituídas antes de alcançar o destino, sem deixar nenhuma ocorrência exposta.
- **Texto substituto com tamanho diferente ou caracteres especiais**: Quando o texto substituto for mais longo ou mais curto que a credencial original, ou contiver símbolos (como aspas, colchetes ou barras) dentro de um envio estruturado a uma ferramenta externa, a mensagem final deve continuar bem formada e legível para o serviço receptor.
- **Regra de substituição sem texto substituto**: A tentativa de criar, editar ou importar uma regra de substituição com o campo de texto substituto vazio ou composto apenas por espaços deve ser rejeitada com mensagem clara de validação.
- **Domínios em bypass de inspeção**: Requisições destinadas a domínios configurados em bypass nunca podem sofrer leitura nem alteração de conteúdo, mesmo quando houver regras de substituição ativas.
- **Conteúdo binário ou acima do limite de inspeção**: Envios não textuais ou maiores que o teto de inspeção configurado na estação não devem ser corrompidos por tentativas parciais de reescrita, preservando o comportamento seguro padrão do gateway.
- **Alertas legados sem texto claro**: Incidentes antigos sem o segredo original armazenado devem ser exibidos normalmente nas listagens, buscas, detalhes e exportações sem causar erros de interface.
- **Armazenamento de preferências indisponível no navegador**: Caso o navegador bloqueie a gravação de preferências locais, a troca de tema deve continuar funcionando durante a sessão ativa e retornar de forma segura ao tema padrão ao reabrir.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: O painel do Control Plane MUST exibir um botão **Configurações** acessível no workspace principal para gerenciar preferências visuais do operador.
- **FR-002**: O painel de Configurações MUST oferecer alternância imediata entre pelo menos dois temas: **Oni Purple Ops** (tema escuro padrão atual) e **Corporativo Clássico** (tema claro corporativo sóbrio, com superfícies neutras claras e contraste elevado).
- **FR-003**: A troca de tema MUST ser aplicada instantaneamente em todas as visões, tabelas, formulários, badges e diálogos do painel sem recarregar a página e sem descartar rascunhos de política ou filtros em uso.
- **FR-004**: A preferência de tema selecionada MUST persistir localmente para o navegador do operador entre recarregamentos e novas sessões, sem afetar a visualização de outros operadores.
- **FR-005**: O modelo de regras de detecção MUST suportar a ação de **substituição** (além de bloqueio e somente alerta), exigindo um texto substituto não vazio sempre que a regra for configurada com essa ação.
- **FR-006**: Quando uma requisição para um domínio monitorado acionar uma regra de substituição, o agente MUST substituir *in-place* todas as ocorrências correspondentes no conteúdo enviado pelo texto substituto da regra, preservando rigorosamente a ordem original e a integridade do texto/prompt digitado pelo usuário, e encaminhar o conteúdo sanitizado ao destino.
- **FR-007**: Quando múltiplas regras forem acionadas na mesma requisição, o sistema MUST aplicar precedência determinística: **bloqueio** prevalece sobre **substituição**, que prevalece sobre **somente alerta**; quando houver múltiplas regras de substituição sem bloqueio, todas as substituições aplicáveis MUST ser aplicadas antes do envio ao destino.
- **FR-008**: Quando o modo global da política estiver definido como `alert_only`, o sistema MUST suspender apenas bloqueios (rebaixando regras de bloqueio para somente alerta), mantendo **ativas** as regras de substituição em trânsito, e o painel MUST exibir um aviso destacado informando que bloqueios estão suspensos enquanto substituições permanecem em vigor.
- **FR-009**: O editor de políticas no painel MUST suportar criação, edição, importação/exportação e simulação local de regras de substituição com seu texto substituto, exibindo no simulador a prévia do texto já substituído.
- **FR-010**: Domínios listados em bypass de inspeção MUST manter precedência máxima e nunca sofrer inspeção ou substituição de conteúdo.
- **FR-011**: Sempre que uma violação for detectada (seja por bloqueio, substituição ou somente alerta), o agente MUST capturar o valor original da credencial detectada (ou todos os segredos únicos capturados na requisição, na ordem exata enviada pelo usuário) e enviá-lo ao Control Plane junto ao incidente, preservando usuário, estação, destino, regra acionada e data/hora.
- **FR-012**: O Control Plane MUST exibir credenciais capturadas mascaradas por padrão nas listagens e detalhes, oferecendo ao administrador autenticado uma ação explícita **Revelar / Copiar** sob demanda para visualizar e copiar o valor exato em texto claro; a integração existente com Telegram MUST permanecer inalterada (mantendo notificações mascaradas e sem novas alterações nesta entrega).
- **FR-013**: As exportações de alertas (CSV e JSON) acionadas pelo administrador autenticado MUST incluir o valor capturado em texto claro (quando disponível no evento), e a retenção da credencial em texto claro MUST acompanhar o mesmo ciclo de vida do alerta correspondente.
- **FR-014**: Alertas históricos anteriores a esta atualização que não possuam valor em texto claro MUST continuar sendo exibidos e consultados normalmente no painel sem falhas.
- **FR-015**: A avaliação e a substituição de credenciais em trânsito MUST continuar operando de forma 100% local na estação durante o envio da requisição, despachando os incidentes ao Control Plane de maneira assíncrona.
- **FR-016**: O Control Plane MUST registrar eventos em **Logs de Auditoria** sempre que ocorrerem ações administrativas sensíveis — incluindo revelação/cópia de credencial em texto claro, exportação de alertas e publicação de política — armazenando data/hora, tipo de ação, identificador do alvo (alerta ou versão da política) e contexto da operação, ficando a tela dedicada de consulta de Logs de Auditoria reservada para uma entrega posterior.

### Key Entities

- **Preferência Visual do Operador**: Configuração local de tema escolhido para o painel (**Oni Purple Ops** ou **Corporativo Clássico**), preservada por navegador.
- **Regra de Detecção com Substituição**: Regra de política composta por identificador único, padrão de detecção, ação (`block`, `replace` ou `alert_only`) e texto substituto obrigatório quando a ação for `replace`.
- **Evento de Alerta com Credencial Capturada**: Registro de incidente contendo os metadados de contexto, a ação aplicada, o resumo mascarado e o valor original capturado em texto claro (quando disponível) para identificação e revogação do segredo comprometido.
- **Registro de Log de Auditoria**: Evento imutável de rastreabilidade administrativa contendo identificador, data/hora, ação sensível executada (revelação de segredo, exportação de alertas ou alteração de política) e referência ao incidente ou versão de política envolvida.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Um operador alterna entre o tema **Oni Purple Ops** e o tema **Corporativo Clássico** pelo botão de Configurações em até 2 cliques, vendo toda a interface atualizada em menos de 1 segundo e com a escolha mantida após recarregar a página.
- **SC-002**: 100% das requisições enviadas a sites e ferramentas de IA monitoradas que acionam uma regra de substituição chegam ao destino contendo o texto substituto no lugar de todas as credenciais detectadas, mantendo o restante do texto utilizável e íntegro.
- **SC-003**: 0% das credenciais detectadas por regras de substituição ou bloqueio chegam em texto claro aos domínios externos monitorados.
- **SC-004**: Um administrador autenticado identifica e copia a credencial exata comprometida a partir de um incidente registrado no Control Plane em menos de 30 segundos após a detecção, permitindo revogar o token ou redefinir a senha correta na primeira tentativa.
- **SC-005**: 100% dos domínios configurados em bypass de inspeção trafegam sem leitura ou alteração de conteúdo, mesmo com regras de substituição ativas.
- **SC-006**: 100% dos alertas históricos sem valor em texto claro permanecem acessíveis para consulta e exportação sem erros na interface.
- **SC-007**: 100% das ações de revelação/cópia de credencial em texto claro, exportação de alertas e publicação de políticas geram o respectivo registro no Log de Auditoria do Control Plane.

## Assumptions

- O modelo atual de autenticação administrativa do Control Plane continuará protegendo o acesso ao painel, às exportações e à revelação de credenciais capturadas; perfis granulares de permissão por usuário não fazem parte deste escopo inicial.
- **Emenda de Governança (Concluída)**: A visualização e exportação controlada de credenciais em texto claro no Control Plane motivou a atualização do **Princípio IV (Privacidade, Segurança por Padrão e Auditoria de Credenciais)** na Constituição do projeto (`.specify/memory/constitution.md`, versão `v2.0.0`), formalizando o modelo aprovado: mascarado por padrão com revelação auditada sob demanda no painel, exportação autorizada com texto claro e notificações externas (Telegram) mantidas mascaradas.
- **Telegram congelado / fora de escopo**: A integração existente com Telegram não receberá novas alterações nesta entrega, permanecendo funcional como está até decisão futura.
- **Tela de Logs de Auditoria em entrega futura**: Esta entrega registra e persiste os eventos de auditoria no Control Plane; a interface visual dedicada para navegar, filtrar e exportar esses logs será especificada e construída em uma entrega posterior.
- Em produção, o canal de comunicação entre as estações e o Control Plane opera sobre transporte protegido, garantindo confidencialidade no envio das credenciais capturadas até o painel.
- A substituição em trânsito aplica-se a conteúdos textuais inspecionados (como mensagens enviadas a chats de IA, formulários web e cargas de texto) dentro do limite de tamanho inspecionado na estação; cargas binárias ou acima do limite preservam o tratamento seguro atual.
- A entrega inclui apenas os dois temas solicitados (**Oni Purple Ops** e **Corporativo Clássico**), sem editor manual de cores personalizadas pelo usuário.
