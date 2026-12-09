# Feature Specification: Parsing de Prompt e Visualização Bruta no Painel

**Feature Branch**: `005-panel-prompt-parsing`

**Created**: 2026-12-08

**Status**: Draft

**Input**: User description: "quero uma demanda prioritária no painels e somente lá, botao de ver bruto, vamos adicioanr parsing para fontes especificas e um genérico, qunado o parsing nao funcionar mostramos o payload bruto, caso funcione mandamos somente o prompt ou a message da requisição, faça somente para o chat chatgpt.com agora"

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Leitura Limpa do Prompt do `chatgpt.com` no Painel de Controle (Priority: P1)

Um analista de segurança abre nos detalhes de um alerta no Painel de Controle uma ocorrência originada do chat `chatgpt.com` e visualiza imediatamente apenas o texto limpo do prompt ou mensagem enviada pelo usuário (já com todas as credenciais mascaradas ou substituídas), sem ruído de metadados técnicos ou parâmetros internos da requisição.

**Why this priority**: É o principal ganho operacional desta entrega. Mensagens capturadas de plataformas de chat vêm cercadas de metadados estruturais que dificultam a leitura rápida durante a triagem; isolar o prompt do usuário reduz o tempo de análise de incidentes reais.

**Independent Test**: Pode ser testado registrando um alerta originado de `chatgpt.com` contendo uma mensagem com texto contextual e uma credencial sensível, abrindo os detalhes do alerta no Painel de Controle e verificando que somente o texto do prompt sanitizado é exibido por padrão, sem metadados periféricos.

**Acceptance Scenarios**:

1. **Given** um alerta originado de uma conversa do chat `chatgpt.com` com contexto textual íntegro contendo metadados da requisição e a mensagem do usuário, **When** o analista abre os detalhes do alerta no Painel de Controle, **Then** o painel exibe por padrão apenas o texto do prompt/mensagem extraído, omitindo os metadados técnicos da requisição.
2. **Given** um alerta do `chatgpt.com` cujo prompt contenha uma ou mais credenciais sensíveis detectadas por regras de bloqueio, substituição em trânsito ou somente alerta, **When** o prompt extraído é exibido nos detalhes do alerta, **Then** todas as credenciais presentes no texto aparecem mascaradas ou substituídas pelo marcador configurado, mantendo a revelação da credencial original restrita à ação auditada de revelação sob demanda.
3. **Given** um alerta do `chatgpt.com` exibindo o prompt limpo no Painel de Controle, **When** o analista aciona a revelação auditada do segredo, **Then** o fluxo de revelação e registro na trilha de auditoria continua funcionando normalmente de forma separada da exibição do prompt.

---

### User Story 2 - Botão "Ver Bruto" Exclusivo no Painel de Controle (Priority: P1)

Quando os detalhes do alerta no Painel de Controle exibem o prompt ou mensagem extraído com sucesso, o analista dispõe de um botão **Ver bruto** para alternar sob demanda entre a leitura limpa do prompt e o conteúdo bruto sanitizado completo da requisição, operando exclusivamente no Painel de Controle sem impactar a estação do usuário final nem os canais externos de mensageria.

**Why this priority**: Mesmo quando o parsing funciona, analistas avançados e auditores precisam inspecionar eventualmente o payload completo recebido (cabeçalhos contextuais, parâmetros ou estrutura completa da requisição) para investigações mais profundas, sem abrir mão da segurança e sem adicionar carga nas estações.

**Independent Test**: Pode ser testado abrindo um alerta do `chatgpt.com` (ou de outra origem com parsing bem-sucedido) no Painel de Controle, clicando no botão **Ver bruto** para visualizar o conteúdo completo sanitizado e clicando novamente para retornar à visão do prompt extraído, confirmando que estações e mensageiro externo não sofrem alterações.

**Acceptance Scenarios**:

1. **Given** os detalhes de um alerta exibindo o prompt extraído no Painel de Controle, **When** o analista aciona o botão **Ver bruto**, **Then** o painel passa a exibir o conteúdo bruto sanitizado completo da requisição (com credenciais devidamente mascaradas ou substituídas) e oferece opção imediata para retornar à visão do prompt extraído.
2. **Given** o painel exibindo a visão bruta sanitizada após o clique em **Ver bruto**, **When** o analista alterna de volta para a visão extraída, **Then** o painel restaura imediatamente a visualização limpa apenas com o prompt/mensagem, sem recarregar a página nem perder o alerta selecionado.
3. **Given** um alerta processado pela estação de trabalho com notificação enviada ao mensageiro externo, **When** o incidente é registrado e visualizado no Painel de Controle, **Then** a estação mantém coleta inalterada sem parsing por provedor, o mensageiro externo continua recebendo apenas o resumo mascarado curto e somente o Painel de Controle executa o parsing e exibe o botão **Ver bruto**.

---

### User Story 3 - Extrator Genérico e Fallback Automático para Payload Bruto (Priority: P2)

O Painel de Controle utiliza uma cadeia de extração extensível composta por extratores de fontes específicas (limitada inicialmente ao chat `chatgpt.com`) e um extrator genérico para outras origens; quando o extrator específico ou o genérico consegue extrair o prompt ou mensagem, o painel exibe somente o texto extraído com o botão **Ver bruto**; quando nenhum extrator consegue interpretar o conteúdo, o painel exibe automaticamente o payload bruto sanitizado sem erros.

**Why this priority**: Garante que o Painel de Controle continue útil para qualquer serviço web ou plataforma de IA além do `chatgpt.com` desde o primeiro dia, com degradação segura e arquitetura preparada para adicionar novos extratores específicos futuramente sem retrabalho.

**Independent Test**: Pode ser testado abrindo no Painel de Controle: (a) um alerta de outra origem com formato comum reconhecido pelo extrator genérico, verificando que exibe a mensagem limpa + botão **Ver bruto**; e (b) um alerta com formato desconhecido, texto livre, evento de telemetria sem prompt ou estrutura incompleta, verificando que o painel exibe automaticamente o payload bruto sanitizado sem mensagens de erro.

**Acceptance Scenarios**:

1. **Given** um alerta de uma origem que ainda não possui extrator específico dedicado, mas cujo corpo contenha uma estrutura comum de prompt ou mensagem reconhecida pelo extrator genérico, **When** o analista abre os detalhes do alerta no Painel de Controle, **Then** o painel exibe apenas o prompt/mensagem extraído pelo extrator genérico e disponibiliza o botão **Ver bruto**.
2. **Given** um alerta cujo conteúdo não seja reconhecido nem pelo extrator específico de `chatgpt.com` nem pelo extrator genérico (por exemplo, formato proprietário desconhecido, telemetria interna ou texto livre sem estrutura), **When** o analista abre os detalhes do alerta no Painel de Controle, **Then** o painel exibe automaticamente o payload bruto sanitizado como visualização padrão, informando claramente que o conteúdo exibido é o payload bruto.
3. **Given** a arquitetura de extração do Painel de Controle, **When** futuras fontes específicas além de `chatgpt.com` precisarem ser adicionadas, **Then** novas fontes podem ser incorporadas à cadeia antes do extrator genérico sem quebrar a visualização de alertas já armazenados nem a compatibilidade do fallback bruto.

---

### Edge Cases

- **Requisições de telemetria ou observabilidade do próprio `chatgpt.com`**: O aplicativo web do ChatGPT envia também eventos internos de telemetria e latência (inclusive em múltiplas linhas ou com campos numéricos alterados por substituição em trânsito) que contêm mensagens de status internas e não representam um prompt digitado pelo usuário. O extrator específico e o genérico devem rejeitar eventos de telemetria/observabilidade para não exibir status internos como se fossem o prompt, fazendo fallback automático para o payload bruto sanitizado.
- **Payload do `chatgpt.com` truncado pelo limite de captura**: Se o corpo da requisição do `chatgpt.com` tiver sido cortado pelo teto máximo de tamanho configurado na política (padrão de 8 KB) e a estrutura ficar incompleta, o extrator específico falha com segurança, delega ao extrator genérico e, se este também não extrair uma mensagem confiável, o painel exibe automaticamente o payload bruto sanitizado preservando o indicador de truncamento.
- **Mudança futura no formato do `chatgpt.com`**: Se o provedor alterar a organização da mensagem enviada pelo chat `chatgpt.com` e o extrator específico não encontrar o texto esperado, o sistema não gera falha na interface e recorre automaticamente ao extrator genérico e ao fallback de payload bruto sanitizado.
- **Requisição do `chatgpt.com` sem texto de prompt**: Se uma requisição do `chatgpt.com` disparar regra apenas em metadado ou URL sem conter mensagem textual no corpo, o sistema faz fallback limpo para o payload bruto sanitizado (ou indica ausência de texto de prompt) sem exibir tela vazia.
- **Conteúdo potencialmente malicioso na mensagem**: Se o prompt extraído ou o payload bruto contiver marcações de página web ou scripts enviados pelo usuário, ambas as visões no Painel de Controle exibem o conteúdo estritamente como texto puro inerte.
- **Alertas legados sem contexto capturado**: Alertas antigos que não possuem contexto armazenado continuam exibindo o aviso informativo de indisponibilidade e não exibem o botão **Ver bruto**.
- **Outras plataformas de chat de IA nesta entrega**: Origens diferentes de `chatgpt.com` (como outros chats corporativos ou assistentes) não recebem extrator específico dedicado nesta etapa, sendo processadas exclusivamente pelo extrator genérico e, em caso de falha, exibindo o payload bruto sanitizado.
- **Alternância entre múltiplos alertas na mesma sessão**: Ao fechar ou trocar para outro alerta após ter clicado em **Ver bruto**, o próximo alerta aberto sempre inicia na visão padrão (prompt extraído quando disponível, ou payload bruto no fallback).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Todo o processamento de parsing de prompt/mensagem e a opção de alternância **Ver bruto** MUST operar exclusivamente no Painel de Controle, sem adicionar lógica de parsing por provedor na estação de trabalho do usuário final e sem alterar o formato resumido enviado aos canais de mensageria externa.
- **FR-002**: Ao exibir os detalhes de um alerta com contexto sanitizado disponível, o Painel de Controle MUST executar uma cadeia de extração em ordem determinística de prioridade a partir da URL obrigatória de origem e do payload sanitizado: (1) extrator específico compatível com a origem do alerta, (2) extrator genérico para estruturas comuns de prompt ou mensagem e (3) fallback automático para o payload bruto sanitizado.
- **FR-003**: Nesta entrega prioritária, a lista de extratores específicos MUST contemplar exclusivamente requisições de chat originadas do ChatGPT (`chatgpt.com` e domínios associados do mesmo serviço), mantendo uma interface padrão única baseada em URL obrigatória para inclusão futura de novas fontes específicas de forma isolada.
- **FR-004**: Sempre que o extrator específico (`chatgpt.com`) ou o extrator genérico extrair com sucesso o prompt ou mensagem do usuário da requisição, o Painel de Controle MUST apresentar por padrão somente esse texto extraído (já sanitizado), ocultando metadados estruturais periféricos.
- **FR-005**: Quando o detalhe do alerta exibir um prompt/mensagem extraído, o Painel de Controle MUST apresentar o botão **Ver bruto** permitindo ao analista alternar sob demanda entre o prompt extraído e o payload bruto sanitizado completo, e retornar ao prompt extraído quando desejar.
- **FR-006**: Quando nenhum extrator conseguir extrair um prompt ou mensagem válido do usuário (incluindo formatos não reconhecidos, eventos internos de telemetria, texto livre ou payloads truncados/corrompidos), o Painel de Controle MUST exibir automaticamente o payload bruto sanitizado sem erros visuais ou mensagens de falha técnica, sinalizando que a exibição atual corresponde ao conteúdo bruto.
- **FR-007**: Tanto a visualização do prompt extraído quanto a visualização do botão **Ver bruto** MUST preservar integralmente todas as máscaras e substituições de credenciais sensíveis aplicadas anteriormente, sem jamais expor credenciais em texto claro fora da ação auditada de revelação sob demanda já existente.
- **FR-008**: O Painel de Controle MUST renderizar tanto o texto extraído quanto o payload bruto exclusivamente como texto puro inerte, prevenindo execução de scripts ou injeção de conteúdo ativo na interface administrativa.
- **FR-009**: A área de detalhes do alerta no Painel de Controle MUST indicar de maneira clara e discreta ao analista se o conteúdo apresentado foi extraído de uma fonte específica (`chatgpt.com`), extraído de forma genérica ou exibido em modo bruto (por fallback ou seleção do botão **Ver bruto**), preservando o indicador de truncamento quando o contexto tiver sido cortado pelo limite configurado.
- **FR-010**: Alertas legados sem contexto capturado MUST continuar exibindo aviso amigável de indisponibilidade sem apresentar botão **Ver bruto** inoperante, e o estado do botão **Ver bruto** MUST ser reiniciado para a visão padrão sempre que o analista selecionar um alerta diferente.

### Key Entities

- **Extrator de Prompt por Fonte**: Componente lógico padronizado no Painel de Controle, obrigatoriamente associado à URL de origem da requisição, responsável por reconhecer e extrair a mensagem/prompt principal do usuário a partir do contexto sanitizado, classificado como específico de uma origem (`chatgpt.com` nesta entrega) ou genérico.
- **Visão de Contexto do Alerta**: Estado de apresentação dos detalhes do alerta no Painel de Controle, contendo o texto extraído (quando disponível), o payload bruto sanitizado original, o indicador da origem da extração (específica, genérica ou bruta) e o modo atualmente selecionado pelo analista.
- **Alerta com Contexto Sanitizado**: Registro de incidente existente no Painel de Controle que fornece a URL obrigatória de origem e o conteúdo sanitizado utilizado como entrada para os extratores e para o modo bruto.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Em 100% dos alertas de envio de prompt do ChatGPT (`chatgpt.com`) cujo contexto capturado esteja íntegro dentro do limite de tamanho, o analista visualiza diretamente apenas o prompt ou mensagem do usuário ao abrir os detalhes do incidente.
- **SC-002**: Em 100% dos alertas em que o parsing funciona, o analista consegue alternar para o payload bruto sanitizado e retornar ao prompt extraído com um único clique no botão **Ver bruto**, sem recarregar a página nem perder o contexto do incidente aberto.
- **SC-003**: Em 100% dos alertas em que nenhum extrator consegue identificar uma mensagem válida do usuário (formatos desconhecidos, eventos internos de telemetria, texto plano ou conteúdo truncado), o painel exibe automaticamente o payload bruto sanitizado sem erros de exibição.
- **SC-004**: 0% das visualizações extraídas ou brutas expõem credenciais em texto claro sem passagem pela ação auditada de revelação, e 0% de processamento adicional é introduzido na estação de trabalho do usuário final.
- **SC-005**: Analistas conseguem ler e compreender a mensagem real enviada pelo usuário em alertas do ChatGPT (`chatgpt.com`) em menos de 10 segundos após abrir o alerta no Painel de Controle, eliminando a leitura manual de estruturas brutas na triagem cotidiana.

## Assumptions

- Toda a infraestrutura de captura, sanitização, limites de tamanho (padrão 8 KB, teto 32 KB), truncamento e revelação auditada de credenciais definida na funcionalidade anterior (`004-alert-prompt-context`) já está em operação e permanece inalterada na estação de trabalho.
- O conteúdo exibido pelo botão **Ver bruto** corresponde ao payload completo já sanitizado armazenado pelo Painel de Controle (mantendo segredos mascarados ou substituídos conforme o Princípio IV da Constituição), enquanto a visualização da credencial original em claro permanece restrita à ação auditada de revelação sob demanda.
- Nesta entrega prioritária, apenas o ChatGPT (`chatgpt.com` / `chat.openai.com`) possui extrator específico; outras plataformas de chat passam pelo extrator genérico e pelo fallback bruto, servindo a interface padrão baseada em URL obrigatória para inclusão gradual de novos extratores específicos em entregas futuras.
- A exportação existente de alertas no Painel de Controle mantém compatibilidade com o contexto sanitizado armazenado sem exigir alterações de formato nesta entrega.
