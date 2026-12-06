# Feature Specification: Empacotamento Portátil e Implantação em Contêiner do Plano de Controle (C2)

**Feature Branch**: `feat/phase2-c2-telemetry`  
**Created**: 2026-12-06  
**Status**: Draft  
**Input**: User description: "Empacotar e orquestrar o Plano de Controle (C2) e seu banco de dados em contêineres portáteis independentes do sistema operacional do servidor hospedeiro, prontos para validação ponta a ponta em ambiente real com estação de trabalho Windows, e integrar esta entrega ao PR da Fase 2."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Implantação Portátil do Plano de Controle em Um Único Comando (Priority: P1)

Como operador de infraestrutura ou engenheiro de segurança, quero iniciar o Plano de Controle (C2) e seu banco de dados persistente em qualquer servidor compatível com contêineres usando um único comando declarativo, sem instalar dependências de compilação ou gerenciar manualmente o banco de dados no sistema operacional hospedeiro.

**Why this priority**: É o valor central desta entrega: eliminar atritos de escolha de sistema operacional no servidor hospedeiro (como um servidor de virtualização ou nuvem) e tornar a subida do Plano de Controle repetível, isolada e imediata.

**Independent Test**: Pode ser testada isoladamente em um servidor limpo com suporte a contêineres configurando as variáveis de ambiente obrigatórias, executando o comando único de inicialização da pilha e verificando que o Plano de Controle responde como saudável após o banco de dados estar pronto.

**Acceptance Scenarios**:

1. **Given** um servidor limpo com runtime de contêineres e arquivo de configuração de ambiente preenchido, **When** o operador inicia a pilha de serviços em um único comando, **Then** o banco de dados sobe e passa na verificação de prontidão antes do Plano de Controle iniciar, o esquema inicial e a política padrão são carregados automaticamente em banco vazio, e o Plano de Controle entra em estado saudável.
2. **Given** o Plano de Controle em execução com políticas personalizadas e alertas registrados, **When** o operador reinicia ou recria os contêineres da pilha sem remover o volume de dados, **Then** 100% das políticas anteriores e do histórico de alertas permanecem íntegros e disponíveis imediatamente após a retomada.
3. **Given** um ambiente de laboratório sem integração configurada para notificações externas ao SOC, **When** o operador inicia a pilha apenas com as credenciais obrigatórias do banco e de autenticação, **Then** o Plano de Controle sobe normalmente em estado saudável sem falhar pela ausência de credenciais opcionais de notificação.

---

### User Story 2 - Isolamento de Segurança e Operação com Menor Privilégio (Priority: P1)

Como engenheiro de segurança, quero que a implantação em contêiner isole o banco de dados na rede interna da pilha, execute o processo do Plano de Controle sem privilégios administrativos e receba todos os segredos exclusivamente por configuração externa, evitando exposição indevida da superfície de ataque.

**Why this priority**: Um Plano de Controle de DLP concentra alertas sensíveis e políticas corporativas; empacotá-lo sem isolamento de rede, usuário sem privilégios e segregação de segredos comprometeria a postura de segurança mesmo em ambiente de testes.

**Independent Test**: Pode ser testada verificando que a porta do banco de dados não está acessível a partir de máquinas externas, inspecionando o usuário efetivo do processo em execução e validando a falha rápida quando tokens obrigatórios estão ausentes.

**Acceptance Scenarios**:

1. **Given** a pilha iniciada com a configuração padrão, **When** uma máquina externa na mesma rede tenta conectar diretamente à porta do banco de dados do servidor hospedeiro, **Then** a conexão é recusada por não haver publicação externa dessa porta, enquanto apenas a porta de serviço do Plano de Controle aceita conexões autorizadas.
2. **Given** o artefato distribuível (imagem de contêiner) construído para o Plano de Controle, **When** o processo é iniciado e o artefato é inspecionado, **Then** o processo executa sob identidade sem privilégios administrativos (*non-root*) e a imagem não contém segredos, código-fonte ou ferramentas de compilação desnecessárias.
3. **Given** um arquivo de ambiente onde credenciais obrigatórias de autenticação de agentes ou administração foram omitidas ou deixadas vazias, **When** o operador tenta iniciar a pilha, **Then** o Plano de Controle recusa a inicialização de forma rápida com mensagem de diagnóstico clara indicando a configuração ausente.

---

### User Story 3 - Validação Ponta a Ponta com Estação de Trabalho Externa (Priority: P2)

Como analista ou mantenedor do projeto, quero conectar uma estação de trabalho Windows separada na rede ao Plano de Controle em contêiner e reproduzir o fluxo completo de sincronização de políticas, envio de alertas mascarados e tolerância a quedas seguindo um roteiro claro na documentação.

**Why this priority**: Garante que a implantação em contêiner não funcione apenas localmente em *loopback*, validando o cenário real de rede distribuída entre servidor de controle e estação de trabalho protegida.

**Independent Test**: Pode ser testada com o Plano de Controle rodando em contêiner em um servidor e o agente rodando em uma estação Windows distinta na mesma rede, verificando publicação de política, bloqueio com alerta mascarado, parada temporária do contêiner e drenagem automática ao retornar.

**Acceptance Scenarios**:

1. **Given** o Plano de Controle saudável em contêiner e uma estação de trabalho Windows configurada com endereço e credencial de agente válidos, **When** uma regra é publicada no Plano de Controle e a estação envia uma requisição que viola essa regra, **Then** a estação sincroniza a política atualizada, bloqueia a requisição localmente e entrega o alerta com o segredo mascarado ao Plano de Controle.
2. **Given** a estação Windows operando conectada ao Plano de Controle em contêiner, **When** o contêiner do Plano de Controle é parado temporariamente e novas violações ocorrem na estação, **Then** a estação mantém o bloqueio local sem degradação e, ao religar o contêiner, entrega todos os alertas pendentes sem duplicação.
3. **Given** um operador seguindo exclusivamente o guia de implantação e validação documentado no repositório, **When** ele executa os passos descritos para servidor e estação Windows, **Then** consegue completar a verificação ponta a ponta sem depender de instruções externas não documentadas.

---

### Edge Cases

- O que acontece se o serviço do Plano de Controle tentar iniciar antes que o banco de dados esteja pronto para aceitar conexões? A orquestração deve condicionar o início do Plano de Controle à aprovação na verificação de prontidão do banco.
- O que acontece se a porta padrão do Plano de Controle já estiver ocupada no servidor hospedeiro? A porta publicada no host deve ser ajustável por variável de ambiente de configuração sem editar a definição estrutural da pilha.
- O que acontece se o operador fornecer um arquivo de política inicial customizado com formato ou expressão regular inválidos? O Plano de Controle deve rejeitar a carga com diagnóstico claro antes de publicar qualquer regra inválida para as estações.
- O que acontece quando o operador precisa parar ou atualizar o contêiner do Plano de Controle durante uma manutenção? O serviço deve responder aos sinais de parada do orquestrador encerrando conexões graciosamente sem corromper registros, enquanto as estações seguem protegendo localmente e retendo alertas até o retorno.
- O que acontece se um operador criar o arquivo real de configuração com segredos dentro do diretório do projeto? Esse arquivo deve ser ignorado automaticamente pelo controle de versão para evitar vazamento acidental de credenciais no repositório.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: O sistema MUST fornecer um pacote executável em contêiner para o Plano de Controle que seja reproduzível, mínimo e independente do sistema operacional do servidor hospedeiro.
- **FR-002**: O sistema MUST fornecer uma definição declarativa de orquestração que inicie o banco de dados persistente e o Plano de Controle em conjunto com um único comando.
- **FR-003**: A orquestração MUST condicionar a inicialização do Plano de Controle à verificação bem-sucedida de prontidão do banco de dados, evitando falhas de corrida no primeiro boot.
- **FR-004**: O contêiner do Plano de Controle MUST expor e configurar verificação automática de integridade para que o orquestrador monitore o estado operacional e suporte reinício automático em caso de falha.
- **FR-005**: Na configuração padrão de orquestração, o banco de dados MUST permanecer isolado em rede interna privada (sem exposição direta de porta para a rede externa) e utilizar volume persistente gerenciado para preservar políticas e alertas entre reinícios e recriações.
- **FR-006**: O processo principal do Plano de Controle dentro do contêiner MUST executar sob usuário sem privilégios administrativos (*non-root*).
- **FR-007**: Todas as configurações sensíveis e variáveis de implantação — incluindo credenciais de banco de dados, tokens segregados de agentes e de administração do SOC, credenciais opcionais de notificação externa e porta publicada — MUST ser injetadas exclusivamente via variáveis de ambiente externas, nunca embutidas na imagem do contêiner.
- **FR-008**: O repositório MUST incluir um arquivo modelo de configuração de ambiente com valores ilustrativos seguros e garantir que arquivos reais contendo segredos locais sejam ignorados pelo controle de versão.
- **FR-009**: Quando iniciado com um banco de dados vazio, o contêiner do Plano de Controle MUST carregar automaticamente uma política inicial padrão válida, permitindo ainda substituir essa política inicial por arquivo externo sem necessidade de reconstruir a imagem.
- **FR-010**: O contêiner do Plano de Controle MUST responder aos sinais de encerramento do orquestrador com parada graciosa, concluindo operações ativas sem corromper o armazenamento.
- **FR-011**: A documentação do repositório MUST incluir instruções claras e copiáveis para implantar o Plano de Controle em servidor dedicado via contêiner e validar o fluxo ponta a ponta com uma estação de trabalho Windows separada na rede.

### Key Entities *(include if feature involves data)*

- **Configuração de Ambiente de Implantação**: Conjunto de parâmetros externos fornecidos no momento da execução (credenciais do banco, tokens de acesso separados por papel, parâmetros opcionais de notificação ao SOC e endereço/porta de escuta), mantido fora do artefato de imagem e fora do controle de versão quando contém segredos reais.
- **Volume de Dados Persistentes**: Unidade de armazenamento gerenciada separadamente do ciclo de vida do contêiner do banco de dados, responsável por reter o histórico de políticas e os alertas registrados através de paradas, atualizações e recriações.
- **Estado de Integridade do Serviço**: Sinalização contínua que reflete se o banco de dados está apto a aceitar operações e se o Plano de Controle está pronto para atender estações e operadores.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Um operador com acesso a um servidor limpo dotado de runtime de contêineres consegue construir e subir toda a pilha do Plano de Controle em menos de 3 minutos executando no máximo 2 etapas manuais (preparar arquivo de ambiente e iniciar a pilha).
- **SC-002**: 100% das políticas personalizadas publicadas e dos alertas armazenados permanecem íntegros após a parada completa e recriação dos contêineres da pilha.
- **SC-003**: 0 portas do banco de dados ficam acessíveis a partir de máquinas externas na configuração padrão, enquanto 100% das requisições autorizadas das estações e do SOC são atendidas pela porta publicada do Plano de Controle.
- **SC-004**: 100% dos processos em execução no contêiner do Plano de Controle operam sem privilégios administrativos e 0 credenciais reais ficam armazenadas no artefato de imagem distribuível.
- **SC-005**: Um analista consegue concluir a validação ponta a ponta entre o Plano de Controle em contêiner e uma estação de trabalho Windows separada na rede — incluindo sincronização de política, bloqueio com alerta mascarado, queda simulada e drenagem pós-retorno — em menos de 10 minutos seguindo apenas a documentação do repositório.

## Assumptions

- O servidor hospedeiro onde o Plano de Controle será implantado já possui um runtime de contêineres com suporte a orquestração declarativa instalado (independentemente da distribuição Linux ou sistema hospedeiro utilizado).
- A estação de trabalho Windows usada nos testes tem conectividade de rede até o endereço e porta publicados pelo servidor do Plano de Controle (seja em rede local, VLAN de laboratório ou túnel VPN).
- A segregação de privilégios entre estações e operadores do SOC mantém o modelo já estabelecido de tokens distintos na mesma porta de entrada da aplicação; em ambientes de produção pública, recomenda-se posicionar um proxy reverso com criptografia de transporte e restrição de rotas administrativas na borda, e uma interface web dedicada ou portas separadas no serviço permanecem fora do escopo desta entrega.
- O processo de compilação do agente para Windows e a instalação da autoridade certificadora de testes na estação utilizam os mecanismos já existentes no projeto.
