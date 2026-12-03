<#
.SYNOPSIS
  Restart the Topolio server.
.DESCRIPTION
  Stops any running topolio.exe (or old netsim.exe), optionally rebuilds, and starts
  target\release\topolio.exe from the repository folder.
  Default: hidden in the background. -Visible: in its own console window
  (closing that window stops the server).
  Environment variables such as TOPOLIO_ADDR (or the old NETSIM_ADDR) are
  inherited from this shell.
.EXAMPLE
  .\restart.ps1
  .\restart.ps1 -Build
  .\restart.ps1 -Build -Visible
#>
param(
    [switch]$Build,
    [switch]$Visible
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$exe  = Join-Path $root 'target\release\topolio.exe'
$port = 8080
$addr = if ($env:TOPOLIO_ADDR) { $env:TOPOLIO_ADDR } else { $env:NETSIM_ADDR }
if ($addr -match ':(\d+)$') { $port = [int]$Matches[1] }

& (Join-Path $root 'stop.ps1')

if ($Build) {
    Write-Host 'Building (cargo build --release)...'
    Push-Location $root
    # cargo prints its progress on stderr. With 'Stop', Windows PowerShell 5.1
    # turns those lines into errors (e.g. when the output is redirected) and
    # aborts the build; only the exit code says whether it failed.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        cargo build --release 2>&1 | ForEach-Object {
            # stderr lines arrive as ErrorRecords; print their plain text.
            if ($_ -is [System.Management.Automation.ErrorRecord]) { Write-Host "$($_.TargetObject)" } else { Write-Host "$_" }
        }
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed (exit $LASTEXITCODE)" }
    } finally {
        $ErrorActionPreference = $previous
        Pop-Location
    }
}

if (-not (Test-Path $exe)) { throw "$exe not found; run with -Build" }

$style = if ($Visible) { 'Normal' } else { 'Hidden' }
$proc = Start-Process -FilePath $exe -WorkingDirectory $root -WindowStyle $style -PassThru
Write-Host "Started topolio.exe (PID $($proc.Id), window: $style)"

$ok = $false
for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Milliseconds 500
    $listen = netstat -ano | Select-String ":$port\s" | Select-String 'LISTENING'
    if ($listen) { $ok = $true; break }
    if ($proc.HasExited) { break }
}

if ($ok) {
    $listen | ForEach-Object { Write-Host $_.Line.Trim() }
    try {
        $code = (Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$port/" -TimeoutSec 5).StatusCode
        Write-Host "http://127.0.0.1:$port/ -> $code"
    } catch { Write-Warning "HTTP check failed: $_" }
} else {
    Write-Warning "topolio is not listening on port $port (exited: $($proc.HasExited))"
}
