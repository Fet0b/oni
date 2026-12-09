#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Remove o Servico do Windows OniDLPAgent, limpa binarios e gerencia a remocao da Root CA.
.DESCRIPTION
    Executa parada graciosa (Fail-Open), remove o servico no SCM, apaga o diretorio de instalacao
    e, em execucao interativa sem -RemoveRootCA/-KeepRootCA, pergunta ao administrador se deve
    remover a Root CA de Cert:\LocalMachine\Root.
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "OniDLPAgent",
    [string]$InstallDir = "$env:ProgramFiles\Oni",
    [string]$DataDir = "$env:ProgramData\Oni",
    [switch]$RemoveRootCA,
    [switch]$KeepRootCA,
    [string]$CACertThumbprint = "",
    [switch]$KeepData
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

Assert-Administrator

if ($ServiceName -notmatch '^[A-Za-z0-9._-]+$') {
    throw "-ServiceName deve conter apenas letras, numeros, '.', '_' ou '-'."
}
if ($RemoveRootCA.IsPresent -and $KeepRootCA.IsPresent) {
    throw "Nao combine -RemoveRootCA e -KeepRootCA simultaneamente."
}

$shouldRemoveRootCA = $false
if ($RemoveRootCA.IsPresent) {
    $shouldRemoveRootCA = $true
} elseif ($KeepRootCA.IsPresent) {
    $shouldRemoveRootCA = $false
} else {
    $isInteractive = $false
    try {
        $isInteractive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected
    } catch {
        $isInteractive = $false
    }

    if ($isInteractive) {
        $answer = Read-Host "Deseja remover a Root CA corporativa de Cert:\LocalMachine\Root? [s/N]"
        $shouldRemoveRootCA = ($answer.Trim() -match '^(s|sim|y|yes)$')
    } else {
        Write-Host "Execucao nao-interativa sem -RemoveRootCA/-KeepRootCA; mantendo a Root CA instalada (use -RemoveRootCA para remover em automacoes)."
        $shouldRemoveRootCA = $false
    }
}

$thumbprintToRemove = $CACertThumbprint.Trim().ToUpperInvariant()
if ($shouldRemoveRootCA -and [string]::IsNullOrWhiteSpace($thumbprintToRemove)) {
    $installedCertPath = Join-Path (Join-Path $DataDir "certs") "ca.crt"
    if (Test-Path -LiteralPath $installedCertPath) {
        $certObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($installedCertPath)
        try {
            $thumbprintToRemove = $certObj.Thumbprint.ToUpperInvariant()
        } finally {
            $certObj.Dispose()
        }
    }
}

$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $existingSvc) {
    if ($existingSvc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        Write-Host "[1/4] Parando servico '$ServiceName' (Fail-Open)..."
        Stop-Service -Name $ServiceName -Force
        $existingSvc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(20))
    }

    Write-Host "[2/4] Removendo servico '$ServiceName' do SCM..."
    $proc = Start-Process -FilePath "sc.exe" -ArgumentList "delete `"$ServiceName`"" -Wait -NoNewWindow -PassThru
    if ($proc.ExitCode -ne 0) {
        throw "Falha ao remover servico '$ServiceName' via sc.exe (codigo $($proc.ExitCode))."
    }
} else {
    Write-Host "[1/4] Servico '$ServiceName' nao encontrado; seguindo com limpeza..."
}

if ($shouldRemoveRootCA) {
    Write-Host "[3/4] Removendo Root CA de Cert:\LocalMachine\Root..."
    if ([string]::IsNullOrWhiteSpace($thumbprintToRemove)) {
        Write-Warning "Nenhum thumbprint informado e ca.crt nao encontrado em '$DataDir\certs'; Root CA nao removida."
    } else {
        $certStorePath = "Cert:\LocalMachine\Root\$thumbprintToRemove"
        if (Test-Path -LiteralPath $certStorePath) {
            Remove-Item -LiteralPath $certStorePath -Force
            Write-Host "      Root CA removida (Thumbprint: $thumbprintToRemove)."
        } else {
            Write-Host "      Root CA (Thumbprint: $thumbprintToRemove) nao encontrada em LocalMachine\Root."
        }
    }
} else {
    Write-Host "[3/4] Mantendo Root CA em Cert:\LocalMachine\Root."
}

Write-Host "[4/4] Limpando regra de firewall e artefatos em '$InstallDir'..."
$fwRuleName = "$ServiceName-Transparent-Proxy"
Get-NetFirewallRule -Name $fwRuleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
}

if (-not $KeepData -and (Test-Path -LiteralPath $DataDir)) {
    Remove-Item -LiteralPath $DataDir -Recurse -Force
    Write-Host "      Diretorio de dados '$DataDir' removido."
} elseif ($KeepData) {
    Write-Host "      Diretorio de dados '$DataDir' preservado (-KeepData)."
}

Write-Host "Desinstalacao concluida."
