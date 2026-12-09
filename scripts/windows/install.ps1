#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Provisiona a Root CA corporativa, binarios e o Servico do Windows OniDLPAgent (LocalSystem).
.DESCRIPTION
    Instala oni-agent.exe (e WinDivert.dll/WinDivert64.sys no modo transparente), aplica ACLs
    restritas (SYSTEM + Administrators), importa a Root CA em Cert:\LocalMachine\Root, configura
    C2_AGENT_TOKEN no ambiente protegido do servico no Registro (sem expor segredos em binPath),
    aplica SDDL impeditivo contra parada por usuarios padrao e inicia o servico.
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "OniDLPAgent",
    [string]$DisplayName = "Oni Endpoint DLP / Local SWG Agent",
    [string]$InstallDir = "$env:ProgramFiles\Oni",
    [string]$DataDir = "$env:ProgramData\Oni",
    [string]$BinaryPath = ".\bin\oni-agent.exe",
    [string]$CACertPath = ".\certs\ca.crt",
    [string]$CAKeyPath = ".\certs\ca.key",
    [string]$PolicyPath = ".\configs\policy.example.json",
    [string]$WinDivertDir = "",
    [string]$C2Url = "",
    [string]$C2Token = "",
    [switch]$ExplicitProxyOnly,
    [string]$ListenAddr = "127.0.0.1:8080",
    [int]$SyncIntervalSeconds = 60
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Este script exige privilegios de Administrador elevados."
    }
}

function Invoke-Sc {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Arguments
    )
    $proc = Start-Process -FilePath "sc.exe" -ArgumentList $Arguments -Wait -NoNewWindow -PassThru
    if ($proc.ExitCode -ne 0) {
        throw "Falha ao executar 'sc.exe $Arguments' (codigo $($proc.ExitCode))."
    }
}

function Set-HardenedAcl {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [switch]$Recurse
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    # Usa SIDs universais independentes de idioma do Windows:
    # *S-1-5-18 = NT AUTHORITY\SYSTEM | *S-1-5-32-544 = BUILTIN\Administrators (Administradores).
    # Aplica /inheritance:r + (OI)(CI)F somente no diretorio; nunca combinar (OI)(CI) com /T
    # porque arquivos nao aceitam flags de heranca de diretorio e ficariam com DACL vazia.
    & icacls.exe $Path /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Falha ao aplicar ACL restrita em '$Path' via icacls.exe."
    }
    if ($Recurse) {
        $children = Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if ($null -ne $children -and @($children).Count -gt 0) {
            # Restaura heranca limpa em todos os subdiretorios e arquivos filhos a partir de $Path.
            & icacls.exe (Join-Path $Path "*") /reset /T | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Falha ao propagar ACL herdada em '$Path' via icacls.exe /reset /T."
            }
        }
    }
}

Assert-Administrator

if ($ServiceName -notmatch '^[A-Za-z0-9._-]+$') {
    throw "-ServiceName deve conter apenas letras, numeros, '.', '_' ou '-'."
}
foreach ($pair in @(
    @{ Name = "-DisplayName"; Value = $DisplayName },
    @{ Name = "-C2Url"; Value = $C2Url },
    @{ Name = "-ListenAddr"; Value = $ListenAddr }
)) {
    if ($pair.Value -match '"') {
        throw "$($pair.Name) nao pode conter aspas duplas."
    }
}

if ($SyncIntervalSeconds -lt 1) {
    throw "-SyncIntervalSeconds deve ser >= 1."
}

$resolvedBinary = (Resolve-Path -LiteralPath $BinaryPath).Path
$resolvedCACert = (Resolve-Path -LiteralPath $CACertPath).Path
$resolvedCAKey  = (Resolve-Path -LiteralPath $CAKeyPath).Path
$resolvedPolicy = (Resolve-Path -LiteralPath $PolicyPath).Path

$transparentMode = -not $ExplicitProxyOnly.IsPresent
$winDivertSourceDir = if ([string]::IsNullOrWhiteSpace($WinDivertDir)) {
    Split-Path -Parent $resolvedBinary
} else {
    (Resolve-Path -LiteralPath $WinDivertDir).Path
}

$winDivertFiles = @("WinDivert.dll", "WinDivert64.sys")
if ($transparentMode) {
    foreach ($file in $winDivertFiles) {
        $candidate = Join-Path $winDivertSourceDir $file
        if (-not (Test-Path -LiteralPath $candidate)) {
            throw "Modo transparente exige '$file' em '$winDivertSourceDir'. Informe -WinDivertDir ou use -ExplicitProxyOnly."
        }
    }
}

# Para o servico antes de substituir binarios se ja estiver instalado.
$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $existingSvc -and $existingSvc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
    Write-Host "[1/6] Parando servico existente '$ServiceName' (Fail-Open)..."
    Stop-Service -Name $ServiceName -Force
    $existingSvc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(20))
}

Write-Host "[2/6] Preparando diretorios e aplicando ACLs restritas (SYSTEM + Administrators)..."
$certsTargetDir = Join-Path $DataDir "certs"
$logsTargetDir  = Join-Path $DataDir "logs"
New-Item -ItemType Directory -Path $certsTargetDir -Force | Out-Null
New-Item -ItemType Directory -Path $logsTargetDir -Force | Out-Null
Set-HardenedAcl -Path $InstallDir -Recurse
Set-HardenedAcl -Path $DataDir -Recurse

Write-Host "[3/6] Copiando binarios, Root CA e politica de bootstrap..."
$targetBinary = Join-Path $InstallDir "oni-agent.exe"
Copy-Item -LiteralPath $resolvedBinary -Destination $targetBinary -Force

foreach ($file in $winDivertFiles) {
    $candidate = Join-Path $winDivertSourceDir $file
    $destFile = Join-Path $InstallDir $file
    if (Test-Path -LiteralPath $candidate) {
        $needsCopy = $true
        if (Test-Path -LiteralPath $destFile) {
            $srcHash = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash
            $dstHash = (Get-FileHash -LiteralPath $destFile -Algorithm SHA256).Hash
            if ($srcHash -eq $dstHash) {
                $needsCopy = $false
            } else {
                # Se WinDivert64.sys estiver em uso pelo kernel, solicita parada do driver antes de substituir.
                & sc.exe stop WinDivert 2>$null | Out-Null
                Start-Sleep -Milliseconds 500
            }
        }
        if ($needsCopy) {
            Copy-Item -LiteralPath $candidate -Destination $destFile -Force
        }
    }
}

$targetCACert  = Join-Path $certsTargetDir "ca.crt"
$targetCAKey   = Join-Path $certsTargetDir "ca.key"
$targetPolicy  = Join-Path $DataDir "policy.json"
$targetStateDB = Join-Path $DataDir "agent-state.db"
$targetLogFile = Join-Path $logsTargetDir "oni-agent.log"

Copy-Item -LiteralPath $resolvedCACert -Destination $targetCACert -Force
Copy-Item -LiteralPath $resolvedCAKey  -Destination $targetCAKey -Force
Copy-Item -LiteralPath $resolvedPolicy -Destination $targetPolicy -Force

# Reaplica ACLs recursivamente nos arquivos copiados para garantir heranca limpa.
Set-HardenedAcl -Path $InstallDir -Recurse
Set-HardenedAcl -Path $DataDir -Recurse

Write-Host "[4/6] Importando Root CA corporativa em Cert:\LocalMachine\Root..."
$caThumbprint = ""
$caCertObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($targetCACert)
try {
    $caThumbprint = $caCertObj.Thumbprint
} finally {
    $caCertObj.Dispose()
}
$existingRootCert = Get-ChildItem -Path "Cert:\LocalMachine\Root" | Where-Object { $_.Thumbprint -eq $caThumbprint } | Select-Object -First 1
if ($null -eq $existingRootCert) {
    Import-Certificate -FilePath $targetCACert -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
    Write-Host "      Root CA instalada (Thumbprint: $caThumbprint)."
} else {
    Write-Host "      Root CA ja presente em LocalMachine\Root (Thumbprint: $caThumbprint)."
}

Write-Host "[5/6] Registrando servico '$ServiceName' como LocalSystem..."
$argParts = @(
    "`"$targetBinary`"",
    "--service-name", "`"$ServiceName`"",
    "--log-file", "`"$targetLogFile`"",
    "--policy", "`"$targetPolicy`"",
    "--ca-cert", "`"$targetCACert`"",
    "--ca-key", "`"$targetCAKey`"",
    "--state-db", "`"$targetStateDB`""
)

if ($transparentMode) {
    $argParts += "--transparent"
} else {
    $argParts += @("--listen", "`"$ListenAddr`"")
}

if (-not [string]::IsNullOrWhiteSpace($C2Url)) {
    $argParts += @("--c2-url", "`"$C2Url`"", "--sync-interval", "${SyncIntervalSeconds}s")
}

$binPathCmd = ($argParts -join " ").Replace('"', '\"')

if ($null -eq $existingSvc) {
    Invoke-Sc -Arguments "create `"$ServiceName`" binPath= `"$binPathCmd`" start= auto obj= LocalSystem DisplayName= `"$DisplayName`""
} else {
    Invoke-Sc -Arguments "config `"$ServiceName`" binPath= `"$binPathCmd`" start= auto obj= LocalSystem DisplayName= `"$DisplayName`""
}

Invoke-Sc -Arguments "description `"$ServiceName`" `"Agente corporativo Oni Endpoint DLP e Local Secure Web Gateway (inspecao local 100% em RAM).`""
Invoke-Sc -Arguments "failure `"$ServiceName`" reset= 86400 actions= restart/5000/restart/10000/restart/30000"
Invoke-Sc -Arguments "failureflag `"$ServiceName`" 1"

# Nunca passa C2_AGENT_TOKEN na linha de comando (binPath); armazena no Registro protegido do servico.
$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
if (-not [string]::IsNullOrWhiteSpace($C2Token)) {
    $existingEnv = @()
    $regItem = Get-ItemProperty -Path $regPath -Name "Environment" -ErrorAction SilentlyContinue
    if ($null -ne $regItem -and $null -ne $regItem.Environment) {
        $existingEnv = @($regItem.Environment | Where-Object { $_ -notlike "C2_AGENT_TOKEN=*" })
    }
    $newEnv = [string[]]($existingEnv + "C2_AGENT_TOKEN=$C2Token")
    Set-ItemProperty -Path $regPath -Name "Environment" -Type MultiString -Value $newEnv
}

# SDDL endurecido: somente SYSTEM (SY) e Administrators (BA) podem parar/pausar/alterar o servico;
# usuarios interativos (IU) e servicos (SU) possuem apenas permissao de consulta de status.
$hardenedSDDL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
Invoke-Sc -Arguments "sdset `"$ServiceName`" `"$hardenedSDDL`""

# No modo transparente, o WinDivert reflete pacotes locais como entrada (Outbound=0) para
# os listeners 18080/18443 do oni-agent.exe; cria regra de Firewall restrita ao binario e portas.
$fwRuleName = "$ServiceName-Transparent-Proxy"
if ($transparentMode) {
    Get-NetFirewallRule -Name $fwRuleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    New-NetFirewallRule `
        -Name $fwRuleName `
        -DisplayName "$DisplayName (Transparent Listeners 18080/18443)" `
        -Direction Inbound `
        -Action Allow `
        -Protocol TCP `
        -LocalPort 18080, 18443 `
        -Program $targetBinary `
        -Profile Any | Out-Null
} else {
    Get-NetFirewallRule -Name $fwRuleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

Write-Host "[6/6] Iniciando servico '$ServiceName'..."
Start-Service -Name $ServiceName
$svcAfter = Get-Service -Name $ServiceName
$svcAfter.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(20))
$svcAfter.Refresh()
if ($svcAfter.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
    throw "Servico '$ServiceName' nao entrou em estado Running (estado atual: $($svcAfter.Status))."
}

Write-Host "Instalacao concluida com sucesso: $ServiceName = $($svcAfter.Status)"
Write-Host "Logs estruturados: $targetLogFile"
