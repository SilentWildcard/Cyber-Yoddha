# CyberSentinel ML Service Persistent Auto-Start Watchdog (Windows)
# Runs the standalone Random Forest URL classifier (port 8001) independently.

$ErrorActionPreference = "Continue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPython = Join-Path $ScriptDir ".venv\Scripts\python.exe"
$LogFile = Join-Path $ScriptDir "ml_service.log"
$LockPort = 8001

function Test-PortListening {
    param([int]$Port)
    try {
        $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
        return $null -ne $conn
    } catch {
        return $false
    }
}

if (Test-PortListening -Port $LockPort) {
    "[$(Get-Date -Format o)] CyberSentinel ML Service is already listening on port $LockPort." | Out-File -Append -FilePath $LogFile -Encoding utf8
    exit 0
}

Set-Location $ScriptDir

while ($true) {
    try {
        "[$(Get-Date -Format o)] Starting CyberSentinel ML Service on 127.0.0.1:$LockPort..." | Out-File -Append -FilePath $LogFile -Encoding utf8
        cmd.exe /c "`"$VenvPython`" -m uvicorn app:app --host 127.0.0.1 --port $LockPort >> `"$LogFile`" 2>&1"
        "[$(Get-Date -Format o)] ML Service exited; restarting in 3s..." | Out-File -Append -FilePath $LogFile -Encoding utf8
    } catch {
        "[$(Get-Date -Format o)] ML Service error: $($_.Exception.Message)" | Out-File -Append -FilePath $LogFile -Encoding utf8
    }
    Start-Sleep -Seconds 3
}
