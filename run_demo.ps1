param(
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8080,
    [switch]$OpenBrowser
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    Write-Error "Isolated virtual environment not found at .venv. See README.md to initialize it."
    exit 1
}

$Url = "http://${BindHost}:${Port}"
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " AI-Powered Network Threat Detection Agent (Hackathon Demo)" -ForegroundColor White
Write-Host " Local URL : $Url" -ForegroundColor Green
Write-Host " Mode      : Strict Local Loopback (No External Connections)" -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Cyan

if ($OpenBrowser) {
    Start-Job -ScriptBlock {
        param($TargetUrl)
        Start-Sleep -Seconds 2
        Start-Process $TargetUrl
    } -ArgumentList $Url | Out-Null
}

& $PythonExe -m demo_app.server --host $BindHost --port $Port
