# Stop every running topolio.exe (and netsim.exe from before the rename).
$procs = Get-Process topolio, netsim -ErrorAction SilentlyContinue
if ($procs) {
    $procs | ForEach-Object {
        Write-Host "Stopping $($_.ProcessName).exe (PID $($_.Id))"
        Stop-Process -Id $_.Id -Force -Confirm:$false
    }
    $procs | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue
} else {
    Write-Host 'topolio.exe is not running'
}
