# Kill-Process.ps1 - Mata un proceso por PID
# Uso: pwsh -File Kill-Process.ps1 -Pid 1234
param([Parameter(Mandatory = $true)][int]$Pid)

try {
    $proc = Get-Process -Id $Pid -ErrorAction Stop
    Stop-Process -Id $Pid -Force
    Write-Host "Proceso $Pid ($($proc.ProcessName)) matado"
} catch {
    Write-Error "Error matando $Pid: $_"
    exit 1
}
