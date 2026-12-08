#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Remove o Servico do Windows OniDLPAgent, limpa binarios e opcionalmente remove a Root CA.
.DESCRIPTION
    Executa parada graciosa (Fail-Open), remove o servico no SCM, apaga o diretorio de instalacao
    e, conforme parametros, remove dados locais e o certificado Root CA de LocalMachine\Root.
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "OniDLPAgent",
    [string]$InstallDir = "$env:ProgramFiles\Oni",
    [string]$DataDir = "$env:ProgramData\Oni",
    [switch]$RemoveRootCA,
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

$thumbprintToRemove = $CACertThumbprint.Trim().ToUpperInvariant()
if ($RemoveRootCA -and [string]::IsNullOrWhiteSpace($thumbprintToRemove)) {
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

if ($RemoveRootCA) {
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
    Write-Host "[3/4] Mantendo Root CA em Cert:\LocalMachine\Root (use -RemoveRootCA para remover)."
}

Write-Host "[4/4] Limpando artefatos em '$InstallDir'..."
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
