# CyberSentinel Persistent Auto-Start Watchdog (Windows)
# Ensures CyberSentinel backend runs independently of editor/agent restarts
# and automatically restarts if the server process exits unexpectedly.

$ErrorActionPreference = "Continue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir = Join-Path $ScriptDir "backend"
$VenvPython = Join-Path $BackendDir ".venv\Scripts\python.exe"
$LogFile = Join-Path $BackendDir "cybersentinel.log"
$LockPort = 8000

function Test-PortListening {
    param([int]$Port)
    try {
        $conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
        return $null -ne $conn
    } catch {
        return $false
    }
}

# Bootstrap virtual environment automatically if missing
if (-not (Test-Path $VenvPython)) {
    "[$(Get-Date -Format o)] Bootstrapping Python virtual environment..." | Out-File -Append -FilePath $LogFile -Encoding utf8
    Push-Location $BackendDir
    python -m venv .venv
    & $VenvPython -m pip install --upgrade pip | Out-File -Append -FilePath $LogFile -Encoding utf8
    & $VenvPython -m pip install -r (Join-Path $BackendDir "requirements.txt") | Out-File -Append -FilePath $LogFile -Encoding utf8
    Pop-Location
}

# Prevent duplicate listeners if already running on port 8000
if (Test-PortListening -Port $LockPort) {
    "[$(Get-Date -Format o)] CyberSentinel is already listening on port $LockPort." | Out-File -Append -FilePath $LogFile -Encoding utf8
    exit 0
}

Set-Location $BackendDir

while ($true) {
    try {
        "[$(Get-Date -Format o)] Starting CyberSentinel FastAPI backend on 127.0.0.1:$LockPort..." | Out-File -Append -FilePath $LogFile -Encoding utf8
        cmd.exe /c "`"$VenvPython`" -m uvicorn main:app --host 127.0.0.1 --port $LockPort >> `"$LogFile`" 2>&1"
        "[$(Get-Date -Format o)] Backend exited; restarting in 3s..." | Out-File -Append -FilePath $LogFile -Encoding utf8
    } catch {
        "[$(Get-Date -Format o)] Backend process error: $($_.Exception.Message)" | Out-File -Append -FilePath $LogFile -Encoding utf8
    }
    Start-Sleep -Seconds 3
}
