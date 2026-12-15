# UniSync.ai launcher - starts the Streamlit app (unisync\app.py) if needed, then opens the browser.
$ErrorActionPreference = "Stop"

$port      = 8501
$url       = "http://localhost:$port"
$healthUrl = "$url/_stcore/health"
$appFile   = Join-Path $PSScriptRoot "unisync\app.py"

function Test-UniSyncRunning {
    try {
        $resp = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 2
        return $resp.StatusCode -eq 200
    } catch {
        return $false
    }
}

if (-not (Test-Path -LiteralPath $appFile)) {
    Write-Host "UniSync app not found: $appFile" -ForegroundColor Red
    Read-Host "Press Enter to close"
    exit 1
}

if (-not (Test-UniSyncRunning)) {
    Write-Host "Starting UniSync.ai on $url ..." -ForegroundColor Cyan

    # WorkingDirectory must be the repo root: the app reads DATA_DIR="data"
    # and .streamlit\secrets.toml relative to it.
    $proc = Start-Process -FilePath "py" `
        -ArgumentList @("-3.14", "-m", "streamlit", "run", $appFile,
                         "--server.port", "$port",
                         "--server.headless", "true",
                         "--browser.gatherUsageStats", "false") `
        -WorkingDirectory $PSScriptRoot `
        -PassThru

    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        if ($proc.HasExited) {
            Write-Host "UniSync failed to start (exit code $($proc.ExitCode))." -ForegroundColor Red
            Read-Host "Press Enter to close"
            exit 1
        }
        if (Test-UniSyncRunning) { break }
        Start-Sleep -Seconds 1
    }

    if (-not (Test-UniSyncRunning)) {
        Write-Host "UniSync did not become ready within 60 seconds." -ForegroundColor Red
        Read-Host "Press Enter to close"
        exit 1
    }
} else {
    Write-Host "UniSync.ai is already running." -ForegroundColor Cyan
}

Start-Process $url
