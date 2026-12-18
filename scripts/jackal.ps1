<#
.SYNOPSIS
    Run the Jackal demo on Windows without make. Needs Docker Desktop and nothing else.

.DESCRIPTION
    The same commands as the Makefile's demo targets, plus a readiness wait so you know when the
    UI is usable. Everything runs offline against the fictional "Grey Holdings" engagement.

    From the repository root:
        .\scripts\jackal.ps1 demo              # build, boot API + UI, migrate and seed
        .\scripts\jackal.ps1 demo -Postgres    # the same on PostgreSQL (a real deployment's shape)
        .\scripts\jackal.ps1 status            # what is running, and is the API ready
        .\scripts\jackal.ps1 seed              # reload the fictional engagement (idempotent)
        .\scripts\jackal.ps1 logs              # follow the API and UI logs (Ctrl+C to stop)
        .\scripts\jackal.ps1 down              # stop, keep data
        .\scripts\jackal.ps1 reset             # stop and delete the demo database

    Pass -Postgres to every command once you started with it, so the database container is
    included. If Windows refuses to run the script, allow it for this window only:
        Set-ExecutionPolicy -Scope Process Bypass
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("demo", "up", "seed", "status", "logs", "down", "reset", "help")]
    [string]$Command = "help",
    [switch]$Postgres,
    [int]$TimeoutSeconds = 300
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$UiPort = if ($env:JACKAL_UI_PORT) { $env:JACKAL_UI_PORT } else { "8088" }
$ApiPort = if ($env:JACKAL_API_PORT) { $env:JACKAL_API_PORT } else { "8000" }

function Invoke-Compose {
    param([string[]]$Arguments)
    $files = @("-f", "docker-compose.yml")
    if ($Postgres) { $files += @("-f", "docker-compose.postgres.yml") }
    & docker compose @files @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "docker compose $($Arguments -join ' ') failed (exit $LASTEXITCODE)"
    }
}

function Assert-Docker {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "Docker isn't installed or isn't on PATH. Install Docker Desktop, then open a new window."
    }
    & docker info *> $null
    if ($LASTEXITCODE -ne 0) {
        throw "Docker isn't running. Start Docker Desktop and wait until it says 'Engine running'."
    }
}

function Get-Readiness {
    try {
        $r = Invoke-RestMethod -Uri "http://localhost:$ApiPort/health/ready" -TimeoutSec 5
        return $r
    } catch {
        return $null
    }
}

function Wait-Ready {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    Write-Host "Waiting for the API to report ready" -NoNewline
    while ((Get-Date) -lt $deadline) {
        $ready = Get-Readiness
        if ($ready -and $ready.status -eq "ready") {
            Write-Host " done."
            return
        }
        Write-Host "." -NoNewline
        Start-Sleep -Seconds 3
    }
    Write-Host ""
    throw "The API wasn't ready after $TimeoutSeconds seconds. See: .\scripts\jackal.ps1 logs"
}

function Show-Status {
    Invoke-Compose @("--profile", "demo", "ps")
    $ready = Get-Readiness
    if ($ready) {
        Write-Host "API: $($ready.status) (http://localhost:$ApiPort)"
    } else {
        Write-Host "API: not answering on http://localhost:$ApiPort"
    }
}

Push-Location $Root
try {
    switch ($Command) {
        "demo" {
            Assert-Docker
            Invoke-Compose @("--profile", "demo", "up", "--build", "-d")
            Wait-Ready
            $db = if ($Postgres) { " on PostgreSQL" } else { "" }
            Write-Host "Jackal is up$db`: http://localhost:$UiPort  (lead@jackal.local / jackal-demo)"
        }
        "up" {
            Assert-Docker
            Invoke-Compose @("up", "--build", "-d")
            Wait-Ready
            Write-Host "Jackal is up without demo data: http://localhost:$UiPort"
        }
        "seed" { Assert-Docker; Invoke-Compose @("run", "--rm", "seed") }
        "status" { Assert-Docker; Show-Status }
        "logs" { Assert-Docker; Invoke-Compose @("logs", "-f", "backend", "frontend") }
        "down" { Assert-Docker; Invoke-Compose @("--profile", "demo", "down") }
        "reset" { Assert-Docker; Invoke-Compose @("--profile", "demo", "down", "--volumes") }
        default { Get-Help $PSCommandPath -Detailed | Out-String | Write-Host }
    }
} finally {
    Pop-Location
}
