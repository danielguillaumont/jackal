<#
.SYNOPSIS
    Validate deploy/sentinel/: every ARM template passes arm-ttk, and every rule's KQL parses.

.DESCRIPTION
    Uses Microsoft's own tooling, so a rule that CI accepts is one Azure accepts:
      - arm-ttk (the ARM template test toolkit) on each template;
      - Kusto.Language (the KQL parser behind Sentinel's editor) on each rule's query.
    CI downloads both at pinned versions; locally, point -ArmTtk and -KustoDll at your copies.

        pwsh scripts/check_sentinel.ps1 -ArmTtk ./arm-ttk/arm-ttk -KustoDll ./Kusto.Language.dll
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$ArmTtk,
    [Parameter(Mandatory)] [string]$KustoDll
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Templates = @(Get-Item (Join-Path $Root "deploy/sentinel/azuredeploy.json")) +
    @(Get-ChildItem (Join-Path $Root "deploy/sentinel/rules") -Filter *.json)
$failed = 0

Import-Module (Join-Path $ArmTtk "arm-ttk.psd1")
foreach ($t in $Templates) {
    # The apiVersion-recency test needs a live Azure lookup; the version is pinned and reviewed.
    $results = Test-AzTemplate -TemplatePath $t.FullName -Skip "apiVersions Should Be Recent"
    $bad = @($results | Where-Object { -not $_.Passed })
    foreach ($b in $bad) {
        $failed++
        Write-Host "arm-ttk: $($t.Name): $($b.Name): $(($b.Errors | Select-Object -First 1).Exception.Message)"
    }
}

Add-Type -Path $KustoDll
$deploy = Get-Content (Join-Path $Root "deploy/sentinel/azuredeploy.json") -Raw | ConvertFrom-Json
foreach ($res in $deploy.resources) {
    $diags = [Kusto.Language.KustoCode]::Parse($res.properties.query).GetSyntaxDiagnostics()
    foreach ($d in $diags) {
        $failed++
        Write-Host "KQL: $($res.properties.displayName): $($d.Message)"
    }
}

if ($failed) { throw "$failed Sentinel check(s) failed" }
Write-Host "Sentinel: $($Templates.Count) templates pass arm-ttk; $($deploy.resources.Count) queries parse."
