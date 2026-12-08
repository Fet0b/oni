# Feature Specification: Contexto de Prompt Sanitizado nos Alertas DLP

**Feature Branch**: `004-alert-prompt-context`

**Created**: 2026-12-08

**Status**: Draft

**Input**: User description: "Capturar e exibir no Painel de Controle o contexto do prompt ou texto da requisição ao redor das credenciais detectadas/substituídas, preservando mascaramento/sanitização por padrão, controle por política/privacidade (LGPD) e limites de tamanho."

## Clarifications

### Session 2026-12-08

- Q: Dentro do contexto sanitizado exibido no Painel de Controle, como devem aparecer as credenciais detectadas por regras de bloqueio (`block`) ou somente alerta (`alert_only`), que não possuem texto substituto próprio? → A: Opção A — Usar o mascaramento padrão de 4 caracteres + `*` (ou `****` para valores de até 4 caracteres) para regras de bloqueio e somente alerta, e o texto substituto configurado para regras de substituição em trânsito.
- Q: Quando uma requisição textual for maior que o limite de 8 KB e a credencial detectada aparecer após os primeiros 8 KB (por exemplo, no final de um histórico longo de chat com IA), qual trecho deve ser capturado no contexto? → A: Opção A — Capturar o texto completo quando couber em 8 KB; se exceder 8 KB e a primeira credencial aparecer além do limite, centralizar o recorte de 8 KB ao redor da primeira ocorrência (com indicador de truncamento no início/fim).
- Q: Quando a requisição de origem vier em formato estruturado (como um corpo de API de chat contendo metadados e o prompt) ou comprimido, o que o contexto sanitizado deve exibir ao analista? → A: Opção A — Capturar o corpo textual completo descomprimido e sanitizado tal como enviado na requisição (respeitando o teto de 8 KB), sem parsing pesado por provedor e executando a extração exclusivamente quando uma regra disparar para minimizar uso de CPU e memória na estação.
- Q: Na listagem principal de alertas do Painel de Controle, o contexto sanitizado (de até 8 KB por alerta) deve ser carregado junto na tabela inteira ou sob demanda ao abrir os detalhes de um alerta? → A: Opção A — A listagem retorna apenas um indicador de disponibilidade de contexto, enquanto o contexto sanitizado completo (até 8 KB) é carregado sob demanda ao abrir os detalhes do alerta.
- Q: O limite máximo de tamanho do contexto capturado (padrão de 8 KB) deve ser configurável centralmente na política de segurança do Painel de Controle ou apenas na inicialização do agente? → A: Opção A — Configurável centralmente na política do Painel de Controle (chave liga/desliga + limite ajustável com padrão de 8 KB e teto rígido máximo de 32 KB validado pelo sistema).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Visualização do Contexto Sanitizado do Prompt no Painel (Priority: P1)

Um analista de segurança abre um alerta gerado por bloqueio, substituição em trânsito ou somente alerta no Painel de Controle e visualiza imediatamente o contexto textual do prompt ou requisição que originou o incidente — com todas as credenciais sensíveis já substituídas ou mascaradas no texto. Com isso, o analista distingue rapidamente se o usuário colou uma credencial real em um pedido operacional legítimo, realizou um teste fictício de validação ou tentou exfiltrar um segredo corporativo, enquanto o valor real da credencial continua oculto atrás da ação auditada de revelação sob demanda.

**Why this priority**: É o valor central da melhoria. Sem o texto ao redor da ocorrência, o analista vê apenas o prefixo mascarado da chave e precisa interromper o usuário ou consultar logs externos para entender a gravidade real do incidente.

**Independent Test**: Pode ser testado enviando uma requisição textual contendo texto ao redor de uma credencial sensível para um domínio monitorado, abrindo o alerta correspondente no Painel de Controle e verificando que o contexto aparece legível com a credencial mascarada/substituída enquanto o valor real permanece protegido atrás da revelação auditada.

**Acceptance Scenarios**:

1. **Given** uma requisição textual enviada por um usuário contendo texto contextual e uma credencial sensível que aciona uma regra de substituição em trânsito ou bloqueio, **When** o analista abre os detalhes do alerta no Painel de Controle, **Then** o painel exibe o contexto sanitizado preservando a redação ao redor com a credencial mascarada ou substituída pelo marcador configurado, sem expor a credencial em texto claro.
2. **Given** um alerta exibindo contexto sanitizado no Painel de Controle, **When** o analista aciona a revelação auditada do segredo, **Then** o valor original da credencial continua disponível mediante registro obrigatório na trilha de auditoria, separadamente da visualização padrão do contexto.
3. **Given** um prompt contendo múltiplas credenciais diferentes no mesmo texto, **When** o alerta é visualizado no Painel de Controle, **Then** todas as ocorrências sensíveis presentes no trecho exibido aparecem devidamente mascaradas ou substituídas, sem deixar nenhum segredo remanescente exposto no contexto.

---

### User Story 2 - Controle de Captura de Contexto por Política e Privacidade (Priority: P2)

Um administrador de segurança configura na política corporativa quando e sob quais limites o contexto textual deve ser capturado, garantindo aderência a princípios de privacidade e minimização de dados (LGPD), evitando armazenamento excessivo de uploads grandes ou arquivos binários e mantendo o canal externo de mensageria instantânea estritamente limitado a resumos curtos e mascarados sem envio de prompts completos.

**Why this priority**: Prompts podem conter dados pessoais, código-fonte proprietário ou informações confidenciais além da credencial em si. Sem governança por política, limites de tamanho e proteção de canais externos, a funcionalidade ampliaria a superfície de exposição e o consumo de armazenamento.

**Independent Test**: Pode ser testado configurando regras de captura na política, enviando textos longos, arquivos binários e alertas comuns, e verificando que o teto de tamanho com indicador de truncamento é respeitado, conteúdo binário é ignorado e notificações em mensageiro externo nunca recebem o prompt completo.

**Acceptance Scenarios**:

1. **Given** um alerta disparado por conteúdo textual que ultrapassa o limite máximo configurado para captura de contexto, **When** o evento é registrado e exibido no Painel de Controle, **Then** o contexto armazenado é truncado de forma segura dentro do limite permitido com indicação explícita de que houve truncamento, preservando legibilidade do texto.
2. **Given** uma requisição cujo corpo seja binário ou mídia não textual (por exemplo, imagem, arquivo compactado de download ou anexo executável), **When** uma regra é acionada na URL ou cabeçalho, **Then** o sistema não tenta capturar conteúdo binário ilegível como contexto de prompt e registra apenas um indicativo claro de ausência de contexto textual.
3. **Given** um alerta com contexto capturado e notificação habilitada para mensageiro externo do time de segurança, **When** a notificação externa é enviada, **Then** o mensageiro externo recebe exclusivamente o resumo mascarado padrão do incidente e jamais recebe o prompt completo.

---

### User Story 3 - Exportação e Compatibilidade com Alertas Legados (Priority: P3)

Um analista exporta incidentes filtrados do Painel de Controle incluindo o contexto sanitizado (quando disponível) sob a mesma trilha de auditoria obrigatória, enquanto alertas históricos registrados antes desta funcionalidade continuam sendo exibidos e exportados normalmente com aviso claro de indisponibilidade de contexto.

**Why this priority**: Garante continuidade operacional para equipes que analisam séries históricas de incidentes e realizam investigações offline sem quebrar compatibilidade com registros existentes.

**Independent Test**: Pode ser testado consultando e exportando uma mistura de alertas antigos (sem contexto) e alertas novos (com contexto), confirmando que os antigos mostram mensagem informativa amigável e os novos trazem o contexto sanitizado protegido contra adulteração de planilhas.

**Acceptance Scenarios**:

1. **Given** alertas antigos registrados antes da ativação da captura de contexto, **When** o analista abre seus detalhes ou exporta a lista no Painel de Controle, **Then** o painel exibe uma mensagem clara informando que o contexto de prompt não está disponível para eventos legados, sem falhas visuais nem erros de sistema.
2. **Given** uma lista de alertas contendo contexto sanitizado, **When** o analista executa a exportação de incidentes no Painel de Controle, **Then** o arquivo exportado inclui a coluna/campo de contexto sanitizado (com proteção contra interpretação de fórmulas em planilhas) e registra o evento de exportação na trilha de auditoria.

---

### Edge Cases

- **Múltiplas credenciais no mesmo prompt**: Se um prompt contiver duas ou mais credenciais (inclusive de tipos ou regras diferentes), o contexto exibido deve garantir que **todas** sejam mascaradas ou substituídas antes de deixar a estação de trabalho.
- **Conteúdo maior que o teto configurado**: Se o texto ultrapassar o limite máximo definido, o corte deve preservar caracteres acentuados e símbolos sem corromper o texto; caso a primeira ocorrência apareça além do teto inicial, o recorte deve ser centralizado ao redor da ocorrência, sinalizando visualmente as extremidades truncadas.
- **Credencial detectada apenas na URL ou cabeçalho sem corpo textual**: Quando a requisição não tiver corpo textual (por exemplo, consulta simples), o alerta deve registrar o incidente normalmente sem falhar, indicando ausência de corpo textual ou reutilizando a URL já mascarada.
- **Indisponibilidade temporária do Painel de Controle**: Enquanto a estação estiver sem conectividade com o painel central, os alertas retidos na fila local devem preservar o contexto sanitizado dentro do limite seguro de tamanho e entregá-lo integralmente após a reconexão, sem gravar segredos em claro em arquivos de log técnico.
- **Conteúdo potencialmente malicioso no prompt do usuário**: Se o texto enviado pelo usuário contiver marcações de página web ou fórmulas de planilha, a visualização no Painel de Controle e a exportação devem tratá-lo como texto puro inerte, impedindo execução de scripts ou fórmulas no navegador/planilha do analista.
- **Regra de bypass de criptografia ativa**: Requisições para domínios em bypass continuam sem inspeção nem captura de contexto.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: O sistema MUST capturar um contexto textual sanitizado quando uma requisição inspecionada acionar uma regra de detecção (bloqueio, substituição em trânsito ou somente alerta), aplicando o texto substituto configurado para ocorrências de substituição em trânsito e o mascaramento padrão de 4 caracteres seguidos de `*` (ou `****` para valores de até 4 caracteres) para ocorrências de bloqueio e somente alerta.
- **FR-002**: O sistema MUST armazenar e transmitir apenas o contexto textual já sanitizado (com todas as credenciais mascaradas ou substituídas), mantendo exclusivamente a credencial sensível isolada disponível por meio da ação auditada de revelação sob demanda (sem armazenar cópia adicional do prompt original em texto claro).
- **FR-003**: O contexto capturado MUST preservar o corpo textual descomprimido tal como enviado na requisição (sem parsing específico de esquema por provedor) e MUST ser extraído exclusivamente quando uma regra de detecção disparar (custo zero no tráfego permitido), abrangendo o conteúdo completo quando couber no limite máximo configurável (padrão de 8 KB por evento) ou centralizando a janela de recorte ao redor da primeira ocorrência quando exceder o teto, aplicando truncamento seguro com indicação explícita nas extremidades cortadas antes do enfileiramento.
- **FR-004**: A captura de contexto sanitizado MUST vir habilitada por padrão para todos os domínios inspecionados (fora das regras de bypass), oferecendo controles explícitos na política de segurança do Painel de Controle para desativá-la globalmente e ajustar o limite máximo de tamanho por evento (padrão de 8 KB, respeitando um teto rígido máximo de 32 KB validado pelo sistema).
- **FR-005**: O sistema MUST ignorar captura de contexto para cargas binárias ou formatos não textuais e MUST truncar conteúdos textuais excedentes ao limite máximo definido com indicador explícito de truncamento, sem comprometer caracteres acentuados nem a estabilidade de memória da estação.
- **FR-006**: O sistema MUST manter a listagem principal de alertas leve retornando apenas um indicador de disponibilidade de contexto, e MUST carregar e exibir o contexto sanitizado completo sob demanda ao abrir os detalhes do alerta no Painel de Controle como texto puro seguro (imune a injeção de conteúdo ativo), mantendo o valor real da credencial oculto por padrão atrás da ação auditada de revelação sob demanda.
- **FR-007**: O sistema MUST manter o comportamento degradado gracioso para alertas legados sem contexto registrado, apresentando aviso informativo claro sem gerar erros nem impedir a visualização dos demais dados do incidente.
- **FR-008**: O sistema MUST preservar a privacidade dos canais de notificação em mensageiro externo e dos registros técnicos operacionais: mensageiros externos MUST continuar recebendo apenas o resumo mascarado curto (sem envio do prompt completo), e logs técnicos locais ou centrais MUST NEVER registrar o contexto bruto nem credenciais em texto claro.
- **FR-009**: Quando a estação operar offline temporariamente, o sistema MUST reter o contexto sanitizado junto ao alerta pendente na fila local segura e entregá-lo ao Painel de Controle na reconexão sem duplicação.
- **FR-010**: Ao exportar incidentes no Painel de Controle, o sistema MUST incluir o contexto sanitizado disponível mantendo a obrigatoriedade do registro de auditoria e a proteção contra injeção de fórmulas em planilhas.

### Key Entities *(include if feature involves data)*

- **Contexto Sanitizado do Alerta**: Trecho textual associado a um evento de violação contendo a redação ao redor da ocorrência com todas as credenciais sensíveis mascaradas ou substituídas, acompanhado de indicação de disponibilidade e eventual truncamento.
- **Política de Captura de Contexto**: Configuração administrativa vinculada à política de segurança que governa quando a captura de contexto está ativa, seu alcance e seus limites máximos de retenção/tamanho.
- **Evento de Alerta Enriquecido**: Registro de incidente consolidado entre a estação e o Painel de Controle contendo os metadados de origem, o resumo mascarado da credencial, o contexto sanitizado opcional e a referência auditável de revelação sob demanda.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% dos contextos exibidos por padrão no Painel de Controle e incluídos na visualização inicial apresentam todas as credenciais correspondentes às regras ativas mascaradas ou substituídas, com 0% de exposição acidental de credenciais em claro na tela padrão ou em logs técnicos.
- **SC-002**: 100% dos alertas disparados por requisições textuais elegíveis exibem o contexto sanitizado nos detalhes do incidente dentro do ciclo normal de telemetria (< 5 segundos em rede normal), mantendo zero alocação adicional de contexto em requisições sem violação e latência local de inspeção abaixo de 50 ms no percentil 95.
- **SC-003**: 100% das requisições binárias não geram lixo ilegível no painel e 100% dos textos que excedem o limite máximo são truncados com indicador visível mantendo o armazenamento por alerta estritamente limitado ao teto configurado.
- **SC-004**: 0% das notificações enviadas a mensageiros externos contêm o prompt completo do usuário.
- **SC-005**: Analistas de segurança conseguem identificar a intenção do prompt (teste fictício vs. uso operacional real) diretamente nos detalhes do alerta sem precisar contatar o usuário final ou consultar logs brutos em pelo menos 90% dos incidentes textuais.

## Assumptions

- A infraestrutura atual de substituição em trânsito, revelação auditada de credenciais e trilha imutável de auditoria já existente no Painel de Controle será reutilizada como base para o controle de acesso e auditoria.
- Limites padrão de armazenamento por alerta (na ordem de poucos kilobytes) e proteção contra conteúdo malicioso na exibição/exportação são requisitos obrigatórios para evitar impacto em largura de banda, armazenamento local em fila offline e segurança do console administrativo.
- Alertas existentes gravados antes desta funcionalidade não possuirão contexto retroativo e serão tratados graciosamente como eventos legados.
