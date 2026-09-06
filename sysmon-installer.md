code 4 sysmon installation: 
#Requires -RunAsAdministrator
# FORSEC-440 Part 2: Sysmon install + verification
# Run elevated on each Windows VM.

$Dir = "C:\Sysmon"
$Exe = "$Dir\Sysmon64.exe"
$Cfg = "$Dir\sysmonconfig.xml"

Write-Host "=== $env:COMPUTERNAME ===" -ForegroundColor Cyan

# --- Preflight -------------------------------------------------
if (-not (Test-Path $Exe)) { Write-Host "MISSING: $Exe" -ForegroundColor Red; exit 1 }
if (-not (Test-Path $Cfg)) { Write-Host "MISSING: $Cfg" -ForegroundColor Red; exit 1 }

$size = (Get-Item $Cfg).Length
if ($size -lt 10KB) {
    Write-Host "Config is only $size bytes - likely an HTML error page, not the real config." -ForegroundColor Red
    exit 1
}
Write-Host "Config OK ($([math]::Round($size/1KB)) KB)" -ForegroundColor Green

# --- Install or update -----------------------------------------
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    Write-Host "Sysmon already present - updating config..." -ForegroundColor Yellow
    & $Exe -c $Cfg
} else {
    Write-Host "Installing Sysmon..." -ForegroundColor Yellow
    & $Exe -accepteula -i $Cfg
}

Start-Sleep -Seconds 3

# --- Verify services -------------------------------------------
Write-Host "`n--- Services ---" -ForegroundColor Cyan
Get-Service Sysmon64, SysmonDrv -ErrorAction SilentlyContinue |
    Format-Table Name, Status, StartType -AutoSize

# --- Verify config loaded --------------------------------------
Write-Host "--- Active config ---" -ForegroundColor Cyan
& $Exe -c | Select-Object -First 12

# --- Generate test events --------------------------------------
Write-Host "`nGenerating test events..." -ForegroundColor Yellow
Start-Process notepad.exe
Start-Sleep -Seconds 2
Get-Process notepad -ErrorAction SilentlyContinue | Stop-Process -Force
ping goog.com -n 2 | Out-Null
Start-Sleep -Seconds 3

# --- Show resulting log events ---------------------------------
Write-Host "`n--- Recent Sysmon events ---" -ForegroundColor Cyan
try {
    Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 15 |
        Select-Object TimeCreated, Id, @{n='Event';e={$_.TaskDisplayName}} |
        Format-Table -AutoSize
    $total = (Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational").Count
    Write-Host "Total events in log: $total" -ForegroundColor Green
} catch {
    Write-Host "Could not read Sysmon log: $_" -ForegroundColor Red
}

Write-Host "`n=== $env:COMPUTERNAME complete ===" -ForegroundColor Cyan