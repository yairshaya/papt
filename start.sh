#!/bin/bash
# PAPT Quick Start Script (Mac/Linux)
echo "PAPT — Prisma Access CDSS Security Validation Platform"
echo "======================================================="

PORT=${1:-8080}

# Create venv if it doesn't exist
if [ ! -d ".venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv .venv
    .venv/bin/pip install -q fastapi "uvicorn[standard]" httpx dnspython python-multipart pydantic aiofiles
fi

echo ""
echo "Starting server on http://localhost:$PORT"
echo "Open your browser: http://localhost:$PORT"
echo "Press Ctrl+C to stop."
echo ""

.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port $PORT --reload
