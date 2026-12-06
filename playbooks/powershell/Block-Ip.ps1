# Block-Ip.ps1 - Bloquea una IP mediante Windows Defender Firewall
# Uso: pwsh -File Block-Ip.ps1 -IpAddress 1.2.3.4
param([Parameter(Mandatory = $true)][string]$IpAddress)

$RuleName = "PurpleFlow-Block-$IpAddress"

try {
    $exists = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
    if (-not $exists) {
        New-NetFirewallRule `
            -DisplayName $RuleName `
            -Direction Inbound `
            -RemoteAddress $IpAddress `
            -Action Block `
            -Enabled True
        Write-Host "Bloqueado: $IpAddress"
    } else {
        Write-Host "Ya bloqueado: $IpAddress"
    }
} catch {
    Write-Error "Error bloqueando $IpAddress: $_"
    exit 1
}
