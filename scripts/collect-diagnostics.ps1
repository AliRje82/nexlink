<#
.SYNOPSIS
    Collects read-only host & NexLink runtime evidence for two-machine validation.
.PARAMETER Role
    Either "Host" (Machine A) or "Client" (Machine B).
.PARAMETER OutputFile
    Path to write the captured report.
#>
param(
    [ValidateSet("Host", "Client")]
    [string]$Role = "Client",
    [string]$OutputFile = "nexlink-diagnostics-$Role.txt"
)

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("=== NexLink Diagnostics ($Role) ===")
$lines.Add("Timestamp: $(Get-Date -Format o)")
$lines.Add("Hostname: $env:COMPUTERNAME")

$os = Get-CimInstance Win32_OperatingSystem
$lines.Add("OS: $($os.Caption) $($os.Version) (Build $($os.BuildNumber)) $($os.OSArchitecture)")

$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
$lines.Add("CPU: $($cpu.Name) | RAM: ${ram} GB")

$lines.Add("`n--- Network Interfaces ---")
Get-NetIPAddress -AddressFamily IPv4,IPv6 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike "fe80*" -and $_.IPAddress -notlike "169.254*" } |
    ForEach-Object { $lines.Add("$($_.InterfaceAlias) | $($_.AddressFamily) | $($_.IPAddress)/$($_.PrefixLength)") }

if ($Role -eq "Host") {
    $lines.Add("`n--- Host RDP Service & NLA ---")
    $svc = Get-Service TermService -ErrorAction SilentlyContinue
    $lines.Add("TermService: $($svc.Status)")
    $nla = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name "UserAuthentication","SecurityLayer","PortNumber" -ErrorAction SilentlyContinue
    $lines.Add("NLA UserAuthentication=$($nla.UserAuthentication), SecurityLayer=$($nla.SecurityLayer), PortNumber=$($nla.PortNumber)")
    $lines.Add("`n--- Host RDP Firewall Rules ---")
    Get-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue |
        ForEach-Object { $lines.Add("$($_.DisplayName) | Enabled=$($_.Enabled) | Direction=$($_.Direction) | Action=$($_.Action)") }
} else {
    $lines.Add("`n--- Client Tunnel Listener (13389) ---")
    $listeners = Get-NetTCPConnection -LocalPort 13389 -State Listen -ErrorAction SilentlyContinue
    if ($listeners) {
        $listeners | ForEach-Object { $lines.Add("LISTEN $($_.LocalAddress):$($_.LocalPort) (PID $($_.OwningProcess))") }
    } else {
        $lines.Add("No listener found on port 13389")
    }
}

$lines.Add("`n--- NexLink Desktop Process Usage ---")
$procs = Get-Process nexlink-desktop -ErrorAction SilentlyContinue
if ($procs) {
    $procs | ForEach-Object {
        $wsMb = [math]::Round($_.WorkingSet64 / 1MB, 1)
        $lines.Add("PID=$($_.Id) | CPU_s=$([math]::Round($_.CPU, 2)) | RAM_MB=$wsMb | Responding=$($_.Responding)")
    }
} else {
    $lines.Add("nexlink-desktop is not currently running")
}

$lines | Set-Content -Path $OutputFile -Encoding UTF8
Write-Host "Wrote diagnostics to $OutputFile"
