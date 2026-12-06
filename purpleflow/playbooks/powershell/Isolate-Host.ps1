# Isolate-Host.ps1 - Aísla el host bloqueando todo el tráfico nuevo
# Uso: pwsh -File Isolate-Host.ps1
#
# ADVERTENCIA: puede cortar la sesión actual. Usar con precaución.
try {
    NetSh advfirewall set allprofiles state on
    NetSh advfirewall firewall add rule name="PurpleFlow-Isolate-In" dir=in action=block
    NetSh advfirewall firewall add rule name="PurpleFlow-Isolate-Out" dir=out action=block
    Write-Host "Host aislado: tráfico bloqueado por defecto"
} catch {
    Write-Error $_
    exit 1
}
