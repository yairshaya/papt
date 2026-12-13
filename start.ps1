# PAPT Quick Start Script (Windows PowerShell)
Write-Host "PAPT — Prisma Access CDSS Security Validation Platform" -ForegroundColor Cyan
Write-Host "=======================================================" -ForegroundColor Cyan

$port = 8080

# Check if venv exists
if (-not (Test-Path ".venv")) {
    Write-Host "Creating Python virtual environment..." -ForegroundColor Yellow
    python -m venv .venv
    .\.venv\Scripts\pip install -q fastapi "uvicorn[standard]" httpx dnspython python-multipart pydantic aiofiles
}

Write-Host ""
Write-Host "Starting server on http://localhost:$port" -ForegroundColor Green
Write-Host "Open your browser and navigate to: http://localhost:$port" -ForegroundColor White
Write-Host "Press Ctrl+C to stop." -ForegroundColor Gray
Write-Host ""

.\.venv\Scripts\uvicorn app.main:app --host 0.0.0.0 --port $port --reload
