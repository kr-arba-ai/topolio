<#
.SYNOPSIS
  Restart the Topolio server.
.DESCRIPTION
  Stops any running topolio.exe (or old netsim.exe), optionally rebuilds, and starts
  target\release\topolio.exe from the repository folder.
  Default: hidden in the background. -Visible: in its own console window
  (closing that window stops the server).
  Port: -Port, else the port in TOPOLIO_ADDR (or the old NETSIM_ADDR), else 8080.
  The server is started on that same port, so the check below always looks at
  the port the server really uses.
  When started from Explorer ("Run with PowerShell"), the window waits for Enter
  at the end so the result (or an error) can be read.
.EXAMPLE
  .\restart.ps1
  .\restart.ps1 -Build
  .\restart.ps1 -Port 8100
  .\restart.ps1 -Build -Visible
#>
param(
    [switch]$Build,
    [switch]$Visible,
    [int]$Port = 0
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$exe  = Join-Path $root 'target\release\topolio.exe'

# Started by double-click / "Run with PowerShell"? Then the window closes as
# soon as the script ends, so keep it open at the end.
$fromExplorer = $false
try {
    $parentId = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID").ParentProcessId
    $fromExplorer = (Get-Process -Id $parentId -ErrorAction Stop).ProcessName -eq 'explorer'
} catch {}

$exitCode = 0
try {
    $addr = if ($env:TOPOLIO_ADDR) { $env:TOPOLIO_ADDR } else { $env:NETSIM_ADDR }
    if ($Port -gt 0) {
        # Keep the host part of an existing address (e.g. 127.0.0.1), change only the port.
        $hostPart = if ($addr -match '^(.*):\d+$') { $Matches[1] } else { '0.0.0.0' }
        $addr = "${hostPart}:$Port"
    } elseif ($addr -match ':(\d+)$') {
        $Port = [int]$Matches[1]
    } else {
        $Port = 8080
    }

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

    # The child inherits this environment; set the address only when a port was chosen here.
    if ($addr) { $env:TOPOLIO_ADDR = $addr }

    $style = if ($Visible) { 'Normal' } else { 'Hidden' }
    $proc = Start-Process -FilePath $exe -WorkingDirectory $root -WindowStyle $style -PassThru
    Write-Host "Started topolio.exe (PID $($proc.Id), window: $style)"

    $ok = $false
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 500
        $listen = netstat -ano | Select-String ":$Port\s" | Select-String 'LISTENING'
        if ($listen) { $ok = $true; break }
        if ($proc.HasExited) { break }
    }

    if ($ok) {
        $listen | ForEach-Object { Write-Host $_.Line.Trim() }
        try {
            $code = (Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$Port/" -TimeoutSec 5).StatusCode
            Write-Host "http://127.0.0.1:$Port/ -> $code"
        } catch { Write-Warning "HTTP check failed: $_" }
    } else {
        Write-Warning "topolio is not listening on port $Port (exited: $($proc.HasExited))"
        $exitCode = 1
    }
} catch {
    Write-Host "ERROR: $_" -ForegroundColor Red
    $exitCode = 1
} finally {
    if ($fromExplorer) { Read-Host 'Press Enter to close' | Out-Null }
}
exit $exitCode
