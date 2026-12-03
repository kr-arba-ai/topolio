# Stop every running netsim.exe.
$procs = Get-Process netsim -ErrorAction SilentlyContinue
if ($procs) {
    $procs | ForEach-Object {
        Write-Host "Stopping netsim.exe (PID $($_.Id))"
        Stop-Process -Id $_.Id -Force -Confirm:$false
    }
    $procs | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue
} else {
    Write-Host 'netsim.exe is not running'
}
