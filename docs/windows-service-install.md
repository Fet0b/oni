# Guia Passo a Passo — Instalação do Agente Oni como Serviço do Windows (`OniDLPAgent`)

Este guia documenta o procedimento completo, testado em ambiente real Windows 64 bits, para compilar, provisionar a Root CA corporativa, instalar o **WinDivert 2.2.2**, registrar e validar o agente **`oni-agent.exe`** como Serviço do Windows (`LocalSystem`) operando em **Modo Transparente (IPv4 + IPv6 + fallback de QUIC)** ou **Proxy Explícito**, conectado ao Control Plane (**C2**) ou em modo *standalone*.

---

## 1. Visão Geral da Arquitetura na Estação Windows

- **Data Plane 100% local**: toda decisão de inspeção (`block`, `replace`, `alert_only`, `allow` e `bypass_tls_domains`) ocorre em RAM (`sync.RWMutex`), sem chamadas síncronas ao C2 ou ao Telegram.
- **Modo Transparente (`--transparent`, padrão do `install.ps1`)**:
  - Intercepta tráfego TCP de saída nas portas **80** e **443** (**IPv4 e IPv6**) via WinDivert (`WINDIVERT_LAYER_NETWORK`) refletindo para os listeners locais dual-stack `:18080` e `:18443`, sem configurar proxy no Windows ou nos navegadores.
  - Descarta UDP/443 (**QUIC / HTTP/3**) diretamente no kernel enquanto o serviço está ativo para que Chrome e Edge façam fallback automático e transparente para TLS sobre TCP/443.
  - Previne loop infinito ignorando o tráfego do próprio PID do agente via `WINDIVERT_LAYER_FLOW` + fallback síncrono em `GetExtendedTcpTable` (`iphlpapi.dll`).
  - **Fail-Open**: ao parar o serviço ou em caso de falha abrupta do processo, todos os handles do WinDivert são fechados e o fluxo direto de rede (TCP 80/443 e UDP 443) é restaurado imediatamente.
- **Identidade do Usuário Real**: mesmo rodando como `LocalSystem`, o agente consulta a sessão interativa de console via `WTSGetActiveConsoleSessionId` + `WTSQuerySessionInformationW` e reporta `DOMÍNIO\usuário` (ou `COMPUTADOR\usuário`) nos alertas.
- **Logs Rotacionados**: gravados em `C:\ProgramData\Oni\logs\oni-agent.log` (rotação automática a cada `10 MB`, até `3` backups), contendo apenas trechos mascarados (`masked_snippet`) — nunca segredos em texto claro nem tokens Bearer.

---

## 2. Pré-requisitos

- Windows 10/11 ou Windows Server 64 bits (**x64**).
- Terminal **PowerShell aberto como Administrador** (elevado).
- Go **1.25+** instalado na máquina de build (`go version`) **ou** binário `oni-agent.exe` já compilado com `CGO_ENABLED=0`.
- *(Opcional — modo conectado ao C2)* Endereço do Control Plane (`oni-c2`) acessível pela estação e o `C2_AGENT_TOKEN`.

Confirme a elevação no PowerShell:

```powershell
$p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
# Esperado: True
```

---

## 3. Compilar o Binário `oni-agent.exe` (`CGO_ENABLED=0`)

O agente é compilado em **Go puro**, sem necessidade de compilador C (`WinDivert.dll` e `iphlpapi.dll` são carregadas dinamicamente em tempo de execução).

### Compilando direto no Windows (PowerShell)

```powershell
cd C:\caminho\para\oni
$env:CGO_ENABLED = "0"
go build -o bin\oni-agent.exe .\cmd\agent
Get-Item bin\oni-agent.exe | Select-Object FullName, Length, LastWriteTime
```

### Cross-compilation a partir do Linux / macOS

```bash
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/oni-agent.exe ./cmd/agent
```

---

## 4. Validar Conectividade e Token com o C2 *(quando conectado ao Control Plane)*

Antes de provisionar o serviço, teste o acesso ao servidor `oni-c2` e a validade do `C2_AGENT_TOKEN`:

```powershell
$C2_URL   = "http://<IP-DO-C2>:9090"   # Em produção fora de VPN, use HTTPS
$C2_TOKEN = "<C2_AGENT_TOKEN>"

# 1. Saúde do Control Plane
Invoke-RestMethod -Uri "$C2_URL/healthz" -TimeoutSec 5 | ConvertTo-Json -Compress

# 2. Leitura da política ativa autenticada como agente
Invoke-RestMethod -Uri "$C2_URL/api/v1/policy" `
  -Headers @{ Authorization = "Bearer $C2_TOKEN" } `
  -TimeoutSec 5 | ConvertTo-Json -Depth 5
```

**Esperado**: `/healthz` responde `{"policy_version":"...","status":"ok"}` e `/api/v1/policy` retorna o JSON da política vigente.

---

## 5. Gerar a Root CA (`certs\ca.crt` e `certs\ca.key`)

> **Atenção de segurança**: **NUNCA** versione `certs/`, `*.crt`, `*.key` ou `*.pem` no Git (já protegidos no `.gitignore`). Em produção, prefira uma Sub-CA corporativa emitida pela PKI interna; em laboratório/homologação, gere a Root CA conforme abaixo.

### Opção A — Geração automática via `oni-agent.exe --gen-ca` *(Lab / Dev)*

O próprio binário gera uma Root CA ECDSA P-256 válida por 10 anos (`CN=Oni Corporate Root CA (Dev), O=Oni Endpoint DLP`) se `certs\ca.crt` ainda não existir:

```powershell
if (-not (Test-Path 'certs\ca.crt')) {
    $p = Start-Process -FilePath '.\bin\oni-agent.exe' `
        -ArgumentList '--gen-ca','--listen','127.0.0.1:18999','--ca-cert','certs\ca.crt','--ca-key','certs\ca.key','--policy','configs\policy.example.json' `
        -PassThru -WindowStyle Hidden
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        if ((Test-Path 'certs\ca.crt') -and (Test-Path 'certs\ca.key')) { break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
}

# Inspecionar Subject, Thumbprint e validade
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path 'certs\ca.crt').Path)
Write-Output ("Subject:    " + $cert.Subject)
Write-Output ("Thumbprint: " + $cert.Thumbprint)
Write-Output ("NotAfter:   " + $cert.NotAfter)
$cert.Dispose()
```

### Opção B — Geração manual via OpenSSL *(Produção / PKI)*

```bash
mkdir -p certs
openssl ecparam -name prime256v1 -genkey -noout -out certs/ca.key
openssl req -x509 -new -key certs/ca.key -sha256 -days 3650 \
  -subj "/O=Oni Endpoint DLP/CN=Oni Corporate Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature" \
  -out certs/ca.crt
```

---

## 6. Baixar e Preparar o WinDivert 2.2.2 x64 *(Modo Transparente)*

O modo transparente exige **`WinDivert.dll`** e **`WinDivert64.sys`** (arquitetura **x64**) no mesmo diretório de origem informado em `-WinDivertDir` (ex.: `.\bin\`).

### Nota sobre o Microsoft Defender

O arquivo oficial `WinDivert-2.2.2-A.zip` (da release `basil00/WinDivert` v2.2.2) frequentemente aciona um falso positivo heurístico no Microsoft Defender (ex.: `Misleading:Win32/Malgent!AMTB`). Em estações gerenciadas, cadastre exclusões pontuais apenas para o diretório de staging (`.\bin`) e o diretório final (`C:\Program Files\Oni`) — **executando o passo de exclusão separadamente do download**:

```powershell
# Passo 6.1 — Criar pasta de destino e registrar exclusões pontuais no Microsoft Defender
$repoBin    = (Resolve-Path '.\bin').Path
$installDir = "$env:ProgramFiles\Oni"
New-Item -ItemType Directory -Path $installDir -Force | Out-Null
Add-MpPreference -ExclusionPath $repoBin, $installDir
```

```powershell
# Passo 6.2 — Baixar WinDivert 2.2.2 oficial e extrair somente x64\WinDivert.dll e x64\WinDivert64.sys
$ErrorActionPreference = 'Stop'
$repoBin    = (Resolve-Path '.\bin').Path
$stagingDir = Join-Path $repoBin '_windivert_staging'
New-Item -ItemType Directory -Path $stagingDir -Force | Out-Null

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$zipPath    = Join-Path $stagingDir 'WinDivert-2.2.2-A.zip'
$extractDir = Join-Path $stagingDir 'extracted'

Invoke-WebRequest -Uri 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip' -OutFile $zipPath
Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

$x64Dir = Get-ChildItem -Path $extractDir -Recurse -Directory -Filter 'x64' | Select-Object -First 1
Copy-Item -LiteralPath (Join-Path $x64Dir.FullName 'WinDivert.dll')   -Destination (Join-Path $repoBin 'WinDivert.dll')   -Force
Copy-Item -LiteralPath (Join-Path $x64Dir.FullName 'WinDivert64.sys') -Destination (Join-Path $repoBin 'WinDivert64.sys') -Force
Remove-Item -Recurse -Force $stagingDir

# Conferir integridade (SHA256) e assinatura Authenticode do driver kernel
Get-FileHash (Join-Path $repoBin 'WinDivert.dll'), (Join-Path $repoBin 'WinDivert64.sys') -Algorithm SHA256 | Format-Table -AutoSize
Get-AuthenticodeSignature (Join-Path $repoBin 'WinDivert64.sys') | Select-Object Status, @{N='Signer';E={$_.SignerCertificate.Subject}} | Format-List
```

**Hashes SHA256 esperados (WinDivert 2.2.2-A x64)**:
- `WinDivert.dll`: `C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2`
- `WinDivert64.sys`: `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2` (`Status: Valid`)

---

## 7. Instalar o Serviço do Windows (`scripts\windows\install.ps1`)

### O que o script `install.ps1` executa automaticamente

1. Para o serviço existente de forma graciosa (**Fail-Open**) caso seja uma atualização.
2. Cria `C:\Program Files\Oni` e `C:\ProgramData\Oni` (`certs/`, `logs/`) aplicando ACLs restritas independentes de idioma via SIDs universais (`*S-1-5-18` = `SYSTEM` e `*S-1-5-32-544` = `Administrators`) e propagando herança limpa aos arquivos filhos (`icacls <dir>\* /reset /T`).
3. Copia `oni-agent.exe`, `WinDivert.dll`, `WinDivert64.sys` (comparando SHA256 para evitar erro de driver em uso em upgrades), `ca.crt`, `ca.key` e `policy.json` de bootstrap.
4. Importa `ca.crt` de forma idempotente em `Cert:\LocalMachine\Root` (confiado por Chrome, Edge e Schannel).
5. Registra o serviço **`OniDLPAgent`** no SCM rodando como `LocalSystem` com início automático (`start= auto`), reinício escalonado em falhas (`5s` / `10s` / `30s`, incluindo saídas não-zero com `failureflag 1`) e **SDDL endurecido** que impede usuários padrão de parar ou alterar o serviço.
6. Grava `C2_AGENT_TOKEN` exclusivamente no valor `Environment` (`REG_MULTI_SZ`) da chave protegida do serviço no Registro (`HKLM:\SYSTEM\CurrentControlSet\Services\OniDLPAgent`) — **nunca** visível em `binPath` ou `sc.exe qc`.
7. No modo transparente, cria a regra de entrada no Windows Defender Firewall (`OniDLPAgent-Transparent-Proxy`) restrita ao binário `C:\Program Files\Oni\oni-agent.exe` nas portas TCP `18080` e `18443`.
8. Inicia o serviço e aguarda o estado `Running`.

### Opção A — Modo Transparente conectado ao C2 *(Recomendado)*

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\install.ps1 `
  -BinaryPath .\bin\oni-agent.exe `
  -CACertPath .\certs\ca.crt `
  -CAKeyPath .\certs\ca.key `
  -PolicyPath .\configs\policy.example.json `
  -WinDivertDir .\bin `
  -C2Url "http://<IP-DO-C2>:9090" `
  -C2Token "<C2_AGENT_TOKEN>" `
  -SyncIntervalSeconds 15
```

### Opção B — Modo Transparente *Standalone* (sem C2, política local)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\install.ps1 `
  -BinaryPath .\bin\oni-agent.exe `
  -CACertPath .\certs\ca.crt `
  -CAKeyPath .\certs\ca.key `
  -PolicyPath .\configs\policy.example.json `
  -WinDivertDir .\bin
```

### Opção C — Modo Proxy Explícito (`-ExplicitProxyOnly`, sem WinDivert)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\install.ps1 `
  -BinaryPath .\bin\oni-agent.exe `
  -CACertPath .\certs\ca.crt `
  -CAKeyPath .\certs\ca.key `
  -PolicyPath .\configs\policy.example.json `
  -ExplicitProxyOnly `
  -ListenAddr "127.0.0.1:8080" `
  -C2Url "http://<IP-DO-C2>:9090" `
  -C2Token "<C2_AGENT_TOKEN>"
```

**Saída esperada**:
```text
Instalacao concluida com sucesso: OniDLPAgent = Running
Logs estruturados: C:\ProgramData\Oni\logs\oni-agent.log
```

---

## 8. Validação Ponta a Ponta

### 8.1 Verificar Serviço, Hardening e Logs de Inicialização

```powershell
# 1. Estado do serviço
Get-Service OniDLPAgent | Format-Table -AutoSize

# 2. Confirmar que C2_AGENT_TOKEN NÃO aparece na linha de comando do serviço
sc.exe qc OniDLPAgent

# 3. Conferir ACLs restritas (apenas SYSTEM e Administrators)
icacls.exe "C:\Program Files\Oni" /T
icacls.exe "C:\ProgramData\Oni" /T

# 4. Acompanhar logs estruturados em tempo real
Get-Content "C:\ProgramData\Oni\logs\oni-agent.log" -Tail 30
```

**Esperado no log**:
- `starting Windows service lifecycle service=OniDLPAgent`
- `policy synchronized from C2` *(ou `loaded cached policy from bbolt`)*
- `oni-agent transparent HTTP listener active addr=:18080`
- `oni-agent transparent HTTPS/SNI listener active addr=:18443`
- `starting WinDivert transparent redirector (ports 80/443)`

### 8.2 Validar Interceptação Transparente (SEM configurar proxy!)

> **Nota sobre `curl.exe` no Windows (Schannel)**: como a Root CA privada não publica servidor CRL/OCSP, passe `--ssl-no-revoke` ao testar via `curl.exe` usando o repositório de certificados do Windows.

```powershell
# Confirmar que nenhum proxy está ativo no Windows (ProxyEnable = 0)
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable, ProxyServer

# 1. Bloqueio 403 Forbidden (texto puro, padrão IPv6 ou IPv4, sem -x)
curl.exe -sS -i --ssl-no-revoke -X POST https://pastebin.com/api/api_post.php `
  -d "secret=AKIAIOSFODNN7EXAMPLE"

# 2. Bloqueio 403 HTML tematizado (simulando navegador)
curl.exe -sS -i --ssl-no-revoke -H "Accept: text/html" -X POST https://pastebin.com/api/api_post.php `
  -d "secret=AKIAIOSFODNN7EXAMPLE"

# 3. Regra alert_only com restauração íntegra de r.Body (esperado: 200 OK ecoando o corpo)
curl.exe -sS -i --ssl-no-revoke -X POST https://httpbin.org/post `
  -d "pass=MinhaEmpresa@2026"

# 4. Teste explícito em IPv4 (-4)
curl.exe -4 -sS -i --ssl-no-revoke -X POST https://pastebin.com/api/api_post.php `
  -d "secret=AKIAIOSFODNN7EXAMPLE"

# 5. Bypass TLS (certificado original da Microsoft preservado, sem MITM)
curl.exe -sS -I -v https://update.microsoft.com
```

### 8.3 Validar Logs Mascarados e Identidade WTS (`DOMÍNIO\usuário`)

```powershell
Get-Content "C:\ProgramData\Oni\logs\oni-agent.log" -Tail 10
```

**Esperado**: linhas `msg=dlp_alert` contendo:
- `username=<DOMINIO_OU_HOST>\<usuario_logado>` (e não `NT AUTHORITY\SYSTEM`);
- `masked_snippet=AKIA****************` / `Minh*************` (nunca o segredo completo);
- Os mesmos eventos visíveis no Console Web do C2 (`http://<IP-DO-C2>:9090/`) e no Bot do Telegram (se configurado).

### 8.4 Validar no Navegador (Chrome / Edge)

1. Feche completamente o navegador (incluindo processos em segundo plano / *Startup Boost*) para recarregar o store `LocalMachine\Root`:
   ```powershell
   taskkill /F /IM msedge.exe 2>$null
   taskkill /F /IM chrome.exe 2>$null
   ```
2. Abra um domínio listado em `monitored_domains` (ex.: `https://chatgpt.com`) e clique no cadeado → **Certificado**:
   - **Emitido por**: `Oni Corporate Root CA (Dev)` (ou sua Root CA corporativa).
3. Envie um texto de teste que dispare uma regra `block` ou `replace` configurada no C2 e valide o bloqueio/mascaramento e o registro no log/C2.

### 8.5 Validar Fail-Open

```powershell
# Parar o serviço como Administrador e confirmar acesso direto imediato (< 3s)
Stop-Service OniDLPAgent
curl.exe -sS -I https://example.com

# Subir novamente
Start-Service OniDLPAgent
Get-Service OniDLPAgent
```

---

## 9. Desinstalação Limpa (`scripts\windows\uninstall.ps1`)

O script executa parada graciosa (**Fail-Open**), remove o serviço do SCM, remove a regra de Firewall `OniDLPAgent-Transparent-Proxy` e limpa `C:\Program Files\Oni` e `C:\ProgramData\Oni`:

```powershell
# Modo interativo (pergunta se deve remover a Root CA de Cert:\LocalMachine\Root)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\uninstall.ps1

# Modo automatizado removendo também a Root CA
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\uninstall.ps1 -RemoveRootCA

# Modo automatizado preservando dados/logs (C:\ProgramData\Oni) e Root CA
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\uninstall.ps1 -KeepRootCA -KeepData
```

---

## 10. Troubleshooting (Problemas Comuns no Windows)

| Sintoma | Causa Provável | Solução |
|---------|----------------|---------|
| Microsoft Defender bloqueia `WinDivert-2.2.2-A.zip` (`Misleading:Win32/Malgent!AMTB`) | Falso positivo heurístico nos utilitários do pacote oficial do WinDivert | Cadastre exclusão pontual (`Add-MpPreference -ExclusionPath`) em um comando separado antes do download (Seção 6) e extraia somente `x64\WinDivert.dll` e `x64\WinDivert64.sys`. |
| `curl: (35) schannel: CRYPT_E_NO_REVOCATION_CHECK` | `curl.exe` nativo exige CRL/OCSP para CAs privadas | Passe `--ssl-no-revoke` nos testes com `curl.exe`. |
| Navegador exibe `NET::ERR_CERT_AUTHORITY_INVALID` após instalar | Chrome/Edge manteve processos em background com cache antigo de certificados/HSTS | Encerre todos os processos do navegador (`taskkill /F /IM msedge.exe` / `chrome.exe`) e reabra. |
| Navegador não interceptava sites Cloudflare (ex.: `chatgpt.com`) | Uso de HTTP/3 (QUIC em UDP/443) ou IPv6 | Garantido pelo agente atual: bloqueio kernel de UDP/443 (fallback automático para TCP/443) + reflexão dual-stack IPv4/IPv6 nas portas `:18080`/`:18443`. |
| Timeout em conexões transparentes com Firewall ativo | Regra de entrada ausente para os listeners refletidos `18080`/`18443` | Reexecute `install.ps1` para recriar a regra `OniDLPAgent-Transparent-Proxy` vinculada a `C:\Program Files\Oni\oni-agent.exe`. |
| Erro `WinDivert64.sys está sendo usado por outro processo` ao reinstalar | Driver kernel `WinDivert` ainda carregado pelo Windows após parar o serviço | O `install.ps1` atual compara o SHA256 (evita cópia redundante) e executa `sc.exe stop WinDivert` automaticamente quando precisa atualizar o `.sys`. |
| Regra Regex não dispara em prompts longos ou JSON | Uso de âncoras `^` e `$` (ex.: `^\d{3}\.\d{3}\.\d{3}-\d{2}$`), que exigem que o corpo inteiro seja apenas o padrão | Use fronteiras de palavra: `\b\d{3}\.\d{3}\.\d{3}-\d{2}\b`. |
